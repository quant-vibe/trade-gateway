//! Domain conversions and `GatewayError`-typed decode helpers wrapping the canonical
//! [`quantvibe_trade_gateway_proto`] wire definitions (from `quant-vibe/api`).
//!
//! All 56 wire messages, enums, and RPC oneofs are re-exported directly from
//! `quantvibe_trade_gateway_proto` so downstream callers keep a stable `gateway_core::proto::*`
//! import path with zero duplicated struct definitions.

use crate::alerts::{TradeAlert, TradeAlertKind};
use crate::decimal::{DecimalError, FixedDecimal};
use crate::error::GatewayError;
use crate::policy::KillSwitchState;
use crate::preferences::{ApprovalStatus, PendingApprovalOrder, UserTradingPreferences};
use crate::types::{
    Account, Asset, AssetClass, ExecutionEnvironment, Fill, FillFilter, HealthStatus, LiveQuote,
    MarketClock, Order, OrderClass, OrderFilter, OrderRequest, OrderSide, OrderStatus, OrderType,
    PluginCapabilities, Position, PositionIntent, ReplaceOrderRequest, StopLossSpec,
    TakeProfitSpec, TimeInForce,
};
use crate::vault::CredentialStatus;
use prost::Message;

pub use quantvibe_trade_gateway_proto::{
    encode_proto, DecimalValue, DecimalValueError, FillAuditEvent, PluginRpcRequest,
    PluginRpcRequestPayload, PluginRpcResponse, PluginRpcResponsePayload, ProtoAccount, ProtoAsset,
    ProtoAssetClass, ProtoCancelOrderRequest, ProtoCancelOrderResponse, ProtoCredentialFieldSpec,
    ProtoCredentialStatus, ProtoEmpty, ProtoExecutionEnvironment, ProtoFill, ProtoGatewayRpcError,
    ProtoGetAssetRequest, ProtoGetClockRequest, ProtoGetClockResponse,
    ProtoGetOrderByClientIdRequest, ProtoGetOrderByClientIdResponse, ProtoHealthStatus,
    ProtoKillSwitchRequest, ProtoKillSwitchState, ProtoListApprovalsResponse,
    ProtoListCredentialsStatusResponse, ProtoListFillsRequest, ProtoListFillsResponse,
    ProtoListOrdersRequest, ProtoListOrdersResponse, ProtoListPluginsResponse,
    ProtoListPositionsResponse, ProtoListTradeAlertsResponse, ProtoMarketClock, ProtoOrder,
    ProtoOrderClass, ProtoOrderSide, ProtoOrderStatus, ProtoOrderType, ProtoPendingApprovalOrder,
    ProtoPluginCapabilities, ProtoPluginMetadata, ProtoPluginTransport, ProtoPosition,
    ProtoPositionIntent, ProtoQuote, ProtoQuotesResponse, ProtoReplaceOrderRequest,
    ProtoStopLossSpec, ProtoSubmitOrderRequest, ProtoTakeProfitSpec, ProtoTimeInForce,
    ProtoTradeAlert, ProtoUserTradingPreferences, UtcTimestamp, CONTENT_TYPE_PROTOBUF,
};

/// Convert a [`FixedDecimal`] into a wire [`DecimalValue`].
pub fn decimal_from_fixed(v: FixedDecimal) -> Result<DecimalValue, DecimalError> {
    DecimalValue::from_scaled_nanos(v.scaled_nanos()).map_err(|_| DecimalError::Overflow)
}

/// Validate and convert a wire [`DecimalValue`] into a [`FixedDecimal`].
pub fn decimal_to_fixed(v: DecimalValue) -> Result<FixedDecimal, DecimalError> {
    let scaled = v.to_scaled_nanos().map_err(|e| match e {
        DecimalValueError::Overflow => DecimalError::Overflow,
        DecimalValueError::NanosOutOfRange(_) | DecimalValueError::SignMismatch { .. } => {
            DecimalError::InvalidFormat(e.to_string())
        }
    })?;
    Ok(FixedDecimal::from_scaled_nanos(scaled))
}

impl From<FixedDecimal> for DecimalValue {
    fn from(v: FixedDecimal) -> Self {
        decimal_from_fixed(v).unwrap_or_else(|_| {
            if v.is_negative() {
                Self {
                    units: i64::MIN,
                    nanos: -999_999_999,
                }
            } else {
                Self {
                    units: i64::MAX,
                    nanos: 999_999_999,
                }
            }
        })
    }
}

impl TryFrom<DecimalValue> for FixedDecimal {
    type Error = GatewayError;

    fn try_from(v: DecimalValue) -> Result<Self, Self::Error> {
        decimal_to_fixed(v)
            .map_err(|e| GatewayError::Parse(format!("invalid protobuf DecimalValue: {e}")))
    }
}

fn opt_dec_to_proto(opt: Option<FixedDecimal>) -> Option<DecimalValue> {
    opt.map(DecimalValue::from)
}

fn opt_proto_to_dec(opt: Option<DecimalValue>) -> Result<Option<FixedDecimal>, GatewayError> {
    match opt {
        None => Ok(None),
        Some(d) => Ok(Some(FixedDecimal::try_from(d)?)),
    }
}

fn req_proto_to_dec(opt: Option<DecimalValue>) -> Result<FixedDecimal, GatewayError> {
    match opt {
        None => Ok(FixedDecimal::ZERO),
        Some(d) => FixedDecimal::try_from(d),
    }
}

impl From<ExecutionEnvironment> for ProtoExecutionEnvironment {
    fn from(v: ExecutionEnvironment) -> Self {
        match v {
            ExecutionEnvironment::Paper => Self::Paper,
            ExecutionEnvironment::Live => Self::Live,
        }
    }
}

/// Convert a raw `ProtoExecutionEnvironment` `i32` enum value into [`ExecutionEnvironment`].
pub fn proto_execution_environment_to_domain(raw: i32) -> ExecutionEnvironment {
    match ProtoExecutionEnvironment::try_from(raw) {
        Ok(ProtoExecutionEnvironment::Live) => ExecutionEnvironment::Live,
        _ => ExecutionEnvironment::Paper,
    }
}

fn asset_class_to_proto(ac: &AssetClass) -> (i32, String) {
    match ac {
        AssetClass::UsEquity => (ProtoAssetClass::UsEquity as i32, String::new()),
        AssetClass::UsOption => (ProtoAssetClass::UsOption as i32, String::new()),
        AssetClass::Crypto => (ProtoAssetClass::Crypto as i32, String::new()),
        AssetClass::Other(s) => (ProtoAssetClass::Other as i32, s.clone()),
    }
}

fn asset_class_from_proto(raw: i32, other: String) -> AssetClass {
    match ProtoAssetClass::try_from(raw) {
        Ok(ProtoAssetClass::UsOption) => AssetClass::UsOption,
        Ok(ProtoAssetClass::Crypto) => AssetClass::Crypto,
        Ok(ProtoAssetClass::Other) if !other.is_empty() => AssetClass::Other(other),
        _ => AssetClass::UsEquity,
    }
}

fn asset_class_opt_from_proto(raw: i32) -> Option<AssetClass> {
    match ProtoAssetClass::try_from(raw) {
        Ok(ProtoAssetClass::UsEquity) => Some(AssetClass::UsEquity),
        Ok(ProtoAssetClass::UsOption) => Some(AssetClass::UsOption),
        Ok(ProtoAssetClass::Crypto) => Some(AssetClass::Crypto),
        _ => None,
    }
}

impl From<OrderSide> for ProtoOrderSide {
    fn from(v: OrderSide) -> Self {
        match v {
            OrderSide::Buy => Self::Buy,
            OrderSide::Sell => Self::Sell,
        }
    }
}

fn order_side_from_proto(raw: i32) -> Result<OrderSide, GatewayError> {
    match ProtoOrderSide::try_from(raw) {
        Ok(ProtoOrderSide::Buy) => Ok(OrderSide::Buy),
        Ok(ProtoOrderSide::Sell) => Ok(OrderSide::Sell),
        _ => Err(GatewayError::Validation("order side unspecified".into())),
    }
}

impl From<OrderType> for ProtoOrderType {
    fn from(v: OrderType) -> Self {
        match v {
            OrderType::Market => Self::Market,
            OrderType::Limit => Self::Limit,
            OrderType::Stop => Self::Stop,
            OrderType::StopLimit => Self::StopLimit,
            OrderType::TrailingStop => Self::TrailingStop,
        }
    }
}

fn order_type_from_proto(raw: i32) -> OrderType {
    match ProtoOrderType::try_from(raw) {
        Ok(ProtoOrderType::Market) => OrderType::Market,
        Ok(ProtoOrderType::Limit) => OrderType::Limit,
        Ok(ProtoOrderType::Stop) => OrderType::Stop,
        Ok(ProtoOrderType::StopLimit) => OrderType::StopLimit,
        Ok(ProtoOrderType::TrailingStop) => OrderType::TrailingStop,
        _ => OrderType::Limit,
    }
}

impl From<OrderClass> for ProtoOrderClass {
    fn from(v: OrderClass) -> Self {
        match v {
            OrderClass::Simple => Self::Simple,
            OrderClass::Bracket => Self::Bracket,
            OrderClass::Oco => Self::Oco,
            OrderClass::Oto => Self::Oto,
        }
    }
}

fn order_class_from_proto(raw: i32) -> OrderClass {
    match ProtoOrderClass::try_from(raw) {
        Ok(ProtoOrderClass::Bracket) => OrderClass::Bracket,
        Ok(ProtoOrderClass::Oco) => OrderClass::Oco,
        Ok(ProtoOrderClass::Oto) => OrderClass::Oto,
        _ => OrderClass::Simple,
    }
}

impl From<TimeInForce> for ProtoTimeInForce {
    fn from(v: TimeInForce) -> Self {
        match v {
            TimeInForce::Day => Self::Day,
            TimeInForce::Gtc => Self::Gtc,
            TimeInForce::Opg => Self::Opg,
            TimeInForce::Cls => Self::Cls,
            TimeInForce::Ioc => Self::Ioc,
            TimeInForce::Fok => Self::Fok,
        }
    }
}

fn time_in_force_from_proto(raw: i32) -> TimeInForce {
    match ProtoTimeInForce::try_from(raw) {
        Ok(ProtoTimeInForce::Gtc) => TimeInForce::Gtc,
        Ok(ProtoTimeInForce::Opg) => TimeInForce::Opg,
        Ok(ProtoTimeInForce::Cls) => TimeInForce::Cls,
        Ok(ProtoTimeInForce::Ioc) => TimeInForce::Ioc,
        Ok(ProtoTimeInForce::Fok) => TimeInForce::Fok,
        _ => TimeInForce::Day,
    }
}

fn time_in_force_opt_from_proto(raw: i32) -> Option<TimeInForce> {
    match ProtoTimeInForce::try_from(raw) {
        Ok(ProtoTimeInForce::Day) => Some(TimeInForce::Day),
        Ok(ProtoTimeInForce::Gtc) => Some(TimeInForce::Gtc),
        Ok(ProtoTimeInForce::Opg) => Some(TimeInForce::Opg),
        Ok(ProtoTimeInForce::Cls) => Some(TimeInForce::Cls),
        Ok(ProtoTimeInForce::Ioc) => Some(TimeInForce::Ioc),
        Ok(ProtoTimeInForce::Fok) => Some(TimeInForce::Fok),
        _ => None,
    }
}

fn position_intent_to_proto(opt: Option<PositionIntent>) -> i32 {
    match opt {
        Some(PositionIntent::BuyToOpen) => ProtoPositionIntent::BuyToOpen as i32,
        Some(PositionIntent::BuyToClose) => ProtoPositionIntent::BuyToClose as i32,
        Some(PositionIntent::SellToOpen) => ProtoPositionIntent::SellToOpen as i32,
        Some(PositionIntent::SellToClose) => ProtoPositionIntent::SellToClose as i32,
        None => ProtoPositionIntent::Unspecified as i32,
    }
}

fn position_intent_from_proto(raw: i32) -> Option<PositionIntent> {
    match ProtoPositionIntent::try_from(raw) {
        Ok(ProtoPositionIntent::BuyToOpen) => Some(PositionIntent::BuyToOpen),
        Ok(ProtoPositionIntent::BuyToClose) => Some(PositionIntent::BuyToClose),
        Ok(ProtoPositionIntent::SellToOpen) => Some(PositionIntent::SellToOpen),
        Ok(ProtoPositionIntent::SellToClose) => Some(PositionIntent::SellToClose),
        _ => None,
    }
}

impl From<OrderStatus> for ProtoOrderStatus {
    fn from(v: OrderStatus) -> Self {
        match v {
            OrderStatus::New => Self::New,
            OrderStatus::Submitted => Self::Submitted,
            OrderStatus::PartiallyFilled => Self::PartiallyFilled,
            OrderStatus::Filled => Self::Filled,
            OrderStatus::Canceled => Self::Canceled,
            OrderStatus::Expired => Self::Expired,
            OrderStatus::Rejected => Self::Rejected,
        }
    }
}

fn order_status_from_proto(raw: i32) -> OrderStatus {
    match ProtoOrderStatus::try_from(raw) {
        Ok(ProtoOrderStatus::New) => OrderStatus::New,
        Ok(ProtoOrderStatus::Submitted) => OrderStatus::Submitted,
        Ok(ProtoOrderStatus::PartiallyFilled) => OrderStatus::PartiallyFilled,
        Ok(ProtoOrderStatus::Filled) => OrderStatus::Filled,
        Ok(ProtoOrderStatus::Canceled) => OrderStatus::Canceled,
        Ok(ProtoOrderStatus::Expired) => OrderStatus::Expired,
        Ok(ProtoOrderStatus::Rejected) => OrderStatus::Rejected,
        _ => OrderStatus::Submitted,
    }
}

impl From<PluginCapabilities> for ProtoPluginCapabilities {
    fn from(c: PluginCapabilities) -> Self {
        Self {
            supports_paper: c.supports_paper,
            supports_live: c.supports_live,
            supports_equities: c.supports_equities,
            supports_options: c.supports_options,
            supports_fractional: c.supports_fractional,
            supports_extended_hours: c.supports_extended_hours,
            supports_bracket_orders: c.supports_bracket_orders,
            supports_oco_orders: c.supports_oco_orders,
            supports_order_replace: c.supports_order_replace,
        }
    }
}

impl From<ProtoPluginCapabilities> for PluginCapabilities {
    fn from(c: ProtoPluginCapabilities) -> Self {
        Self {
            supports_paper: c.supports_paper,
            supports_live: c.supports_live,
            supports_equities: c.supports_equities,
            supports_options: c.supports_options,
            supports_fractional: c.supports_fractional,
            supports_extended_hours: c.supports_extended_hours,
            supports_bracket_orders: c.supports_bracket_orders,
            supports_oco_orders: c.supports_oco_orders,
            supports_order_replace: c.supports_order_replace,
        }
    }
}

impl From<HealthStatus> for ProtoHealthStatus {
    fn from(h: HealthStatus) -> Self {
        Self {
            ok: h.ok,
            plugin_id: h.plugin_id,
            environment: ProtoExecutionEnvironment::from(h.environment) as i32,
            message: h.message,
            latency_ms: h.latency_ms,
        }
    }
}

impl From<ProtoHealthStatus> for HealthStatus {
    fn from(h: ProtoHealthStatus) -> Self {
        Self {
            ok: h.ok,
            plugin_id: h.plugin_id,
            environment: proto_execution_environment_to_domain(h.environment),
            message: h.message,
            latency_ms: h.latency_ms,
        }
    }
}

impl From<Account> for ProtoAccount {
    fn from(a: Account) -> Self {
        Self {
            plugin_id: a.plugin_id,
            environment: ProtoExecutionEnvironment::from(a.environment) as i32,
            account_id: a.account_id,
            account_label: a.account_label,
            status: a.status,
            currency: a.currency,
            cash: Some(a.cash.into()),
            buying_power: Some(a.buying_power.into()),
            equity: Some(a.equity.into()),
            non_marginable_buying_power: opt_dec_to_proto(a.non_marginable_buying_power),
            last_equity: opt_dec_to_proto(a.last_equity),
            options_trading_level: a.options_trading_level as u32,
            shorting_enabled: a.shorting_enabled,
            trading_blocked: a.trading_blocked,
            account_blocked: a.account_blocked,
            trade_suspended_by_user: a.trade_suspended_by_user,
            pattern_day_trader: a.pattern_day_trader,
            daytrade_count: a.daytrade_count,
        }
    }
}

impl TryFrom<ProtoAccount> for Account {
    type Error = GatewayError;

    fn try_from(a: ProtoAccount) -> Result<Self, Self::Error> {
        Ok(Self {
            plugin_id: a.plugin_id,
            environment: proto_execution_environment_to_domain(a.environment),
            account_id: a.account_id,
            account_label: a.account_label,
            status: a.status,
            currency: a.currency,
            cash: req_proto_to_dec(a.cash)?,
            buying_power: req_proto_to_dec(a.buying_power)?,
            equity: req_proto_to_dec(a.equity)?,
            non_marginable_buying_power: opt_proto_to_dec(a.non_marginable_buying_power)?,
            last_equity: opt_proto_to_dec(a.last_equity)?,
            options_trading_level: a.options_trading_level.min(u8::MAX as u32) as u8,
            shorting_enabled: a.shorting_enabled,
            trading_blocked: a.trading_blocked,
            account_blocked: a.account_blocked,
            trade_suspended_by_user: a.trade_suspended_by_user,
            pattern_day_trader: a.pattern_day_trader,
            daytrade_count: a.daytrade_count,
        })
    }
}

impl From<Position> for ProtoPosition {
    fn from(p: Position) -> Self {
        let (ac, other) = asset_class_to_proto(&p.asset_class);
        Self {
            symbol: p.symbol,
            broker_symbol: p.broker_symbol,
            asset_class: ac,
            asset_class_other: other,
            qty: Some(p.qty.into()),
            avg_entry_price: Some(p.avg_entry_price.into()),
            current_price: Some(p.current_price.into()),
            market_value: Some(p.market_value.into()),
            unrealized_pl: Some(p.unrealized_pl.into()),
            cost_basis: opt_dec_to_proto(p.cost_basis),
        }
    }
}

impl TryFrom<ProtoPosition> for Position {
    type Error = GatewayError;

    fn try_from(p: ProtoPosition) -> Result<Self, Self::Error> {
        Ok(Self {
            symbol: p.symbol,
            broker_symbol: p.broker_symbol,
            asset_class: asset_class_from_proto(p.asset_class, p.asset_class_other),
            qty: req_proto_to_dec(p.qty)?,
            avg_entry_price: req_proto_to_dec(p.avg_entry_price)?,
            current_price: req_proto_to_dec(p.current_price)?,
            market_value: req_proto_to_dec(p.market_value)?,
            unrealized_pl: req_proto_to_dec(p.unrealized_pl)?,
            cost_basis: opt_proto_to_dec(p.cost_basis)?,
        })
    }
}

impl From<Order> for ProtoOrder {
    fn from(o: Order) -> Self {
        let (ac, other) = asset_class_to_proto(&o.asset_class);
        Self {
            id: o.id,
            client_order_id: o.client_order_id,
            plugin_id: o.plugin_id,
            symbol: o.symbol,
            broker_symbol: o.broker_symbol,
            asset_class: ac,
            asset_class_other: other,
            side: ProtoOrderSide::from(o.side) as i32,
            order_type: ProtoOrderType::from(o.order_type) as i32,
            order_class: ProtoOrderClass::from(o.order_class) as i32,
            time_in_force: ProtoTimeInForce::from(o.time_in_force) as i32,
            qty: opt_dec_to_proto(o.qty),
            notional: opt_dec_to_proto(o.notional),
            filled_qty: Some(o.filled_qty.into()),
            filled_avg_price: opt_dec_to_proto(o.filled_avg_price),
            limit_price: opt_dec_to_proto(o.limit_price),
            stop_price: opt_dec_to_proto(o.stop_price),
            extended_hours: o.extended_hours,
            status: ProtoOrderStatus::from(o.status) as i32,
            raw_status: o.raw_status,
            position_intent: position_intent_to_proto(o.position_intent),
            submitted_at_utc: o.submitted_at_utc.unwrap_or_default(),
            filled_at_utc: o.filled_at_utc.unwrap_or_default(),
            parent_order_id: o.parent_order_id.unwrap_or_default(),
            legs: o.legs.into_iter().map(ProtoOrder::from).collect(),
        }
    }
}

impl TryFrom<ProtoOrder> for Order {
    type Error = GatewayError;

    fn try_from(o: ProtoOrder) -> Result<Self, Self::Error> {
        let legs: Vec<Order> = o
            .legs
            .into_iter()
            .map(Order::try_from)
            .collect::<Result<_, _>>()?;
        Ok(Self {
            id: o.id,
            client_order_id: o.client_order_id,
            plugin_id: o.plugin_id,
            symbol: o.symbol,
            broker_symbol: o.broker_symbol,
            asset_class: asset_class_from_proto(o.asset_class, o.asset_class_other),
            side: order_side_from_proto(o.side)?,
            order_type: order_type_from_proto(o.order_type),
            order_class: order_class_from_proto(o.order_class),
            time_in_force: time_in_force_from_proto(o.time_in_force),
            qty: opt_proto_to_dec(o.qty)?,
            notional: opt_proto_to_dec(o.notional)?,
            filled_qty: req_proto_to_dec(o.filled_qty)?,
            filled_avg_price: opt_proto_to_dec(o.filled_avg_price)?,
            limit_price: opt_proto_to_dec(o.limit_price)?,
            stop_price: opt_proto_to_dec(o.stop_price)?,
            extended_hours: o.extended_hours,
            status: order_status_from_proto(o.status),
            raw_status: o.raw_status,
            position_intent: position_intent_from_proto(o.position_intent),
            submitted_at_utc: (!o.submitted_at_utc.is_empty()).then_some(o.submitted_at_utc),
            filled_at_utc: (!o.filled_at_utc.is_empty()).then_some(o.filled_at_utc),
            parent_order_id: (!o.parent_order_id.is_empty()).then_some(o.parent_order_id),
            legs,
        })
    }
}

impl From<Fill> for ProtoFill {
    fn from(f: Fill) -> Self {
        Self {
            id: f.id,
            order_id: f.order_id,
            client_order_id: f.client_order_id.unwrap_or_default(),
            plugin_id: f.plugin_id,
            symbol: f.symbol,
            broker_symbol: f.broker_symbol,
            side: ProtoOrderSide::from(f.side) as i32,
            qty: Some(f.qty.into()),
            price: Some(f.price.into()),
            executed_at_utc: f.executed_at_utc,
        }
    }
}

impl TryFrom<ProtoFill> for Fill {
    type Error = GatewayError;

    fn try_from(f: ProtoFill) -> Result<Self, Self::Error> {
        Ok(Self {
            id: f.id,
            order_id: f.order_id,
            client_order_id: (!f.client_order_id.is_empty()).then_some(f.client_order_id),
            plugin_id: f.plugin_id,
            symbol: f.symbol,
            broker_symbol: f.broker_symbol,
            side: order_side_from_proto(f.side)?,
            qty: req_proto_to_dec(f.qty)?,
            price: req_proto_to_dec(f.price)?,
            executed_at_utc: f.executed_at_utc,
        })
    }
}

impl From<Asset> for ProtoAsset {
    fn from(a: Asset) -> Self {
        let (ac, other) = asset_class_to_proto(&a.asset_class);
        Self {
            symbol: a.symbol,
            broker_symbol: a.broker_symbol,
            asset_class: ac,
            asset_class_other: other,
            name: a.name,
            exchange: a.exchange,
            status: a.status,
            tradable: a.tradable,
            marginable: a.marginable,
            shortable: a.shortable,
            easy_to_borrow: a.easy_to_borrow,
            fractionable: a.fractionable,
            overnight_tradable: a.overnight_tradable,
        }
    }
}

impl From<ProtoAsset> for Asset {
    fn from(a: ProtoAsset) -> Self {
        Self {
            symbol: a.symbol,
            broker_symbol: a.broker_symbol,
            asset_class: asset_class_from_proto(a.asset_class, a.asset_class_other),
            name: a.name,
            exchange: a.exchange,
            status: a.status,
            tradable: a.tradable,
            marginable: a.marginable,
            shortable: a.shortable,
            easy_to_borrow: a.easy_to_borrow,
            fractionable: a.fractionable,
            overnight_tradable: a.overnight_tradable,
        }
    }
}

impl From<LiveQuote> for ProtoQuote {
    fn from(q: LiveQuote) -> Self {
        Self {
            symbol: q.symbol,
            bid_price: opt_dec_to_proto(q.bid_price),
            ask_price: opt_dec_to_proto(q.ask_price),
            last_price: opt_dec_to_proto(q.last_price),
            timestamp_utc: q.timestamp_utc.unwrap_or_default(),
        }
    }
}

impl From<MarketClock> for ProtoMarketClock {
    fn from(c: MarketClock) -> Self {
        Self {
            timestamp_utc: c.timestamp_utc,
            is_open: c.is_open,
            next_open_utc: c.next_open_utc,
            next_close_utc: c.next_close_utc,
            session_phase: c.session_phase,
            can_trade_equities: c.can_trade_equities,
            can_trade_options: c.can_trade_options,
            is_extended_hours: c.is_extended_hours,
            schedule_mode: c.schedule_mode,
        }
    }
}

impl From<ProtoMarketClock> for MarketClock {
    fn from(c: ProtoMarketClock) -> Self {
        Self {
            timestamp_utc: c.timestamp_utc,
            is_open: c.is_open,
            next_open_utc: c.next_open_utc,
            next_close_utc: c.next_close_utc,
            session_phase: c.session_phase,
            can_trade_equities: c.can_trade_equities,
            can_trade_options: c.can_trade_options,
            is_extended_hours: c.is_extended_hours,
            schedule_mode: c.schedule_mode,
        }
    }
}

impl From<&OrderRequest> for ProtoSubmitOrderRequest {
    fn from(r: &OrderRequest) -> Self {
        let ac = match &r.asset_class {
            Some(a) => asset_class_to_proto(a).0,
            None => ProtoAssetClass::Unspecified as i32,
        };
        Self {
            plugin_id: r.plugin_id.clone().unwrap_or_default(),
            symbol: r.symbol.clone(),
            asset_class: ac,
            side: ProtoOrderSide::from(r.side) as i32,
            order_type: ProtoOrderType::from(r.order_type) as i32,
            order_class: ProtoOrderClass::from(r.order_class) as i32,
            time_in_force: ProtoTimeInForce::from(r.time_in_force) as i32,
            qty: opt_dec_to_proto(r.qty),
            notional: opt_dec_to_proto(r.notional),
            limit_price: opt_dec_to_proto(r.limit_price),
            stop_price: opt_dec_to_proto(r.stop_price),
            trail_percent: opt_dec_to_proto(r.trail_percent),
            trail_price: opt_dec_to_proto(r.trail_price),
            extended_hours: r.extended_hours,
            client_order_id: r.client_order_id.clone(),
            position_intent: position_intent_to_proto(r.position_intent),
            take_profit: r.take_profit.as_ref().map(|tp| ProtoTakeProfitSpec {
                limit_price: Some(tp.limit_price.into()),
            }),
            stop_loss: r.stop_loss.as_ref().map(|sl| ProtoStopLossSpec {
                stop_price: Some(sl.stop_price.into()),
                limit_price: opt_dec_to_proto(sl.limit_price),
            }),
            reference_price: opt_dec_to_proto(r.reference_price),
            extra: r
                .extra
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }
}

impl TryFrom<ProtoSubmitOrderRequest> for OrderRequest {
    type Error = GatewayError;

    fn try_from(r: ProtoSubmitOrderRequest) -> Result<Self, Self::Error> {
        let take_profit = match r.take_profit {
            Some(tp) => Some(TakeProfitSpec {
                limit_price: req_proto_to_dec(tp.limit_price)?,
            }),
            None => None,
        };
        let stop_loss = match r.stop_loss {
            Some(sl) => Some(StopLossSpec {
                stop_price: req_proto_to_dec(sl.stop_price)?,
                limit_price: opt_proto_to_dec(sl.limit_price)?,
            }),
            None => None,
        };
        Ok(Self {
            plugin_id: (!r.plugin_id.is_empty()).then_some(r.plugin_id),
            symbol: r.symbol,
            asset_class: asset_class_opt_from_proto(r.asset_class),
            side: order_side_from_proto(r.side)?,
            order_type: order_type_from_proto(r.order_type),
            order_class: order_class_from_proto(r.order_class),
            time_in_force: time_in_force_from_proto(r.time_in_force),
            qty: opt_proto_to_dec(r.qty)?,
            notional: opt_proto_to_dec(r.notional)?,
            limit_price: opt_proto_to_dec(r.limit_price)?,
            stop_price: opt_proto_to_dec(r.stop_price)?,
            trail_percent: opt_proto_to_dec(r.trail_percent)?,
            trail_price: opt_proto_to_dec(r.trail_price)?,
            extended_hours: r.extended_hours,
            client_order_id: r.client_order_id,
            position_intent: position_intent_from_proto(r.position_intent),
            take_profit,
            stop_loss,
            reference_price: opt_proto_to_dec(r.reference_price)?,
            extra: r.extra.into_iter().collect(),
        })
    }
}

/// Convert a domain order ID and [`ReplaceOrderRequest`] into [`ProtoReplaceOrderRequest`].
pub fn proto_replace_order_request_from_domain(
    order_id: &str,
    r: &ReplaceOrderRequest,
) -> ProtoReplaceOrderRequest {
    ProtoReplaceOrderRequest {
        order_id: order_id.to_string(),
        plugin_id: r.plugin_id.clone().unwrap_or_default(),
        qty: opt_dec_to_proto(r.qty),
        time_in_force: r
            .time_in_force
            .map(|t| ProtoTimeInForce::from(t) as i32)
            .unwrap_or(0),
        limit_price: opt_dec_to_proto(r.limit_price),
        stop_price: opt_dec_to_proto(r.stop_price),
        trail: opt_dec_to_proto(r.trail),
        client_order_id: r.client_order_id.clone().unwrap_or_default(),
        stop_limit_price: opt_dec_to_proto(r.stop_limit_price),
    }
}

/// Convert a wire [`ProtoReplaceOrderRequest`] into `(order_id, ReplaceOrderRequest)`.
pub fn proto_replace_order_request_into_domain(
    p: ProtoReplaceOrderRequest,
) -> Result<(String, ReplaceOrderRequest), GatewayError> {
    Ok((
        p.order_id,
        ReplaceOrderRequest {
            plugin_id: (!p.plugin_id.is_empty()).then_some(p.plugin_id),
            qty: opt_proto_to_dec(p.qty)?,
            time_in_force: time_in_force_opt_from_proto(p.time_in_force),
            limit_price: opt_proto_to_dec(p.limit_price)?,
            stop_price: opt_proto_to_dec(p.stop_price)?,
            stop_limit_price: opt_proto_to_dec(p.stop_limit_price)?,
            trail: opt_proto_to_dec(p.trail)?,
            client_order_id: (!p.client_order_id.is_empty()).then_some(p.client_order_id),
        },
    ))
}

impl From<&OrderFilter> for ProtoListOrdersRequest {
    fn from(f: &OrderFilter) -> Self {
        Self {
            status: f.status.clone().unwrap_or_default(),
            limit: f.limit.unwrap_or(0).min(u32::MAX as usize) as u32,
            symbols: f.symbols.clone(),
        }
    }
}

impl From<ProtoListOrdersRequest> for OrderFilter {
    fn from(r: ProtoListOrdersRequest) -> Self {
        Self {
            status: (!r.status.is_empty()).then_some(r.status),
            limit: (r.limit > 0).then_some(r.limit as usize),
            symbols: r.symbols,
        }
    }
}

impl From<&FillFilter> for ProtoListFillsRequest {
    fn from(f: &FillFilter) -> Self {
        Self {
            symbol: f.symbol.clone().unwrap_or_default(),
            limit: f.limit.unwrap_or(0).min(u32::MAX as usize) as u32,
        }
    }
}

impl From<ProtoListFillsRequest> for FillFilter {
    fn from(r: ProtoListFillsRequest) -> Self {
        Self {
            symbol: (!r.symbol.is_empty()).then_some(r.symbol),
            limit: (r.limit > 0).then_some(r.limit as usize),
        }
    }
}

impl From<KillSwitchState> for ProtoKillSwitchState {
    fn from(k: KillSwitchState) -> Self {
        Self {
            enabled: k.enabled,
            reason: k.reason,
            allow_risk_reducing_closes: k.allow_risk_reducing_closes,
            updated_at_utc: k.updated_at_utc,
        }
    }
}

impl From<CredentialStatus> for ProtoCredentialStatus {
    fn from(s: CredentialStatus) -> Self {
        Self {
            profile_id: s.profile_id,
            plugin_id: s.plugin_id,
            environment: ProtoExecutionEnvironment::from(s.environment) as i32,
            configured: s.configured,
            field_names: s.field_names,
            updated_at_utc: s.updated_at_utc,
            revision: s.revision,
            write_only: s.write_only,
            revealable: s.revealable,
        }
    }
}

impl From<&UserTradingPreferences> for ProtoUserTradingPreferences {
    fn from(p: &UserTradingPreferences) -> Self {
        Self {
            allowed_symbols: p.allowed_symbols.clone(),
            blocked_symbols: p.blocked_symbols.clone(),
            allow_equities: p.allow_equities,
            allow_options: p.allow_options,
            allow_short_equity: p.allow_short_equity,
            allow_extended_hours: p.allow_extended_hours,
            allow_fractional_shares: p.allow_fractional_shares,
            allow_naked_short_calls: p.allow_naked_short_calls,
            max_order_notional: Some(p.max_order_notional.into()),
            max_single_position_pct: Some(p.max_single_position_pct.into()),
            max_daily_loss: Some(p.max_daily_loss.into()),
            max_drawdown_pct: Some(p.max_drawdown_pct.into()),
            max_orders_per_day: p.max_orders_per_day.min(u32::MAX as usize) as u32,
            require_approval: p.require_approval,
            approval_threshold_usd: opt_dec_to_proto(p.approval_threshold_usd),
            updated_at_utc: p.updated_at_utc.clone(),
            require_bracket_on_entry: Some(p.require_bracket_on_entry),
            wash_sale_policy: Some(p.wash_sale_policy.as_str().to_string()),
            target_invested_cap_usd: opt_dec_to_proto(p.target_invested_cap_usd),
        }
    }
}

impl TryFrom<ProtoUserTradingPreferences> for UserTradingPreferences {
    type Error = GatewayError;

    fn try_from(p: ProtoUserTradingPreferences) -> Result<Self, Self::Error> {
        let defaults = UserTradingPreferences::default();
        let wash_sale_policy = match p.wash_sale_policy {
            Some(ref raw) if !raw.trim().is_empty() => {
                crate::wash_sale::WashSalePolicy::parse_str(raw)?
            }
            _ => defaults.wash_sale_policy,
        };
        Ok(Self {
            allowed_symbols: p.allowed_symbols,
            blocked_symbols: p.blocked_symbols,
            allow_equities: p.allow_equities,
            allow_options: p.allow_options,
            allow_short_equity: p.allow_short_equity,
            allow_extended_hours: p.allow_extended_hours,
            allow_fractional_shares: p.allow_fractional_shares,
            allow_naked_short_calls: p.allow_naked_short_calls,
            max_order_notional: match p.max_order_notional {
                Some(d) => FixedDecimal::try_from(d)?,
                None => defaults.max_order_notional,
            },
            max_single_position_pct: match p.max_single_position_pct {
                Some(d) => FixedDecimal::try_from(d)?,
                None => defaults.max_single_position_pct,
            },
            max_daily_loss: match p.max_daily_loss {
                Some(d) => FixedDecimal::try_from(d)?,
                None => defaults.max_daily_loss,
            },
            max_drawdown_pct: match p.max_drawdown_pct {
                Some(d) => FixedDecimal::try_from(d)?,
                None => defaults.max_drawdown_pct,
            },
            max_orders_per_day: p.max_orders_per_day as usize,
            require_approval: p.require_approval,
            approval_threshold_usd: opt_proto_to_dec(p.approval_threshold_usd)?,
            require_bracket_on_entry: p
                .require_bracket_on_entry
                .unwrap_or(defaults.require_bracket_on_entry),
            wash_sale_policy,
            target_invested_cap_usd: opt_proto_to_dec(p.target_invested_cap_usd)?,
            updated_at_utc: p.updated_at_utc,
        })
    }
}

impl From<&TradeAlert> for ProtoTradeAlert {
    fn from(a: &TradeAlert) -> Self {
        Self {
            alert_id: a.alert_id.clone(),
            kind: a.kind.as_str().to_string(),
            plugin_id: a.plugin_id.clone(),
            environment: ProtoExecutionEnvironment::from(a.environment) as i32,
            symbol: a.symbol.clone().unwrap_or_default(),
            client_order_id: a.client_order_id.clone().unwrap_or_default(),
            broker_order_id: a.broker_order_id.clone().unwrap_or_default(),
            notional: opt_dec_to_proto(a.notional),
            detail: a.detail.clone(),
            occurred_at_utc: a.occurred_at_utc.clone(),
        }
    }
}

impl TryFrom<ProtoTradeAlert> for TradeAlert {
    type Error = GatewayError;

    fn try_from(a: ProtoTradeAlert) -> Result<Self, Self::Error> {
        let kind = match a.kind.as_str() {
            "order_submitted" => TradeAlertKind::OrderSubmitted,
            "order_filled" => TradeAlertKind::OrderFilled,
            "order_rejected_by_policy" => TradeAlertKind::OrderRejectedByPolicy,
            "order_pending_approval" => TradeAlertKind::OrderPendingApproval,
            "kill_switch_tripped" => TradeAlertKind::KillSwitchTripped,
            "daily_loss_limit_hit" => TradeAlertKind::DailyLossLimitHit,
            _ => TradeAlertKind::BrokerUnavailable,
        };
        Ok(Self {
            alert_id: a.alert_id,
            kind,
            plugin_id: a.plugin_id,
            environment: proto_execution_environment_to_domain(a.environment),
            symbol: (!a.symbol.is_empty()).then_some(a.symbol),
            client_order_id: (!a.client_order_id.is_empty()).then_some(a.client_order_id),
            broker_order_id: (!a.broker_order_id.is_empty()).then_some(a.broker_order_id),
            notional: opt_proto_to_dec(a.notional)?,
            detail: a.detail,
            occurred_at_utc: a.occurred_at_utc,
        })
    }
}

impl From<&PendingApprovalOrder> for ProtoPendingApprovalOrder {
    fn from(p: &PendingApprovalOrder) -> Self {
        let status = match p.status {
            ApprovalStatus::Pending => "pending",
            ApprovalStatus::Approved => "approved",
            ApprovalStatus::Rejected => "rejected",
        };
        Self {
            approval_id: p.approval_id.clone(),
            plugin_id: p.plugin_id.clone(),
            environment: ProtoExecutionEnvironment::from(p.environment) as i32,
            canonical_symbol: p.canonical_symbol.clone(),
            estimated_notional: opt_dec_to_proto(p.estimated_notional),
            reason: p.reason.clone(),
            status: status.to_string(),
            created_at_utc: p.created_at_utc.clone(),
            resolved_at_utc: p.resolved_at_utc.clone().unwrap_or_default(),
            resolution_note: p.resolution_note.clone().unwrap_or_default(),
            broker_order_id: p.broker_order_id.clone().unwrap_or_default(),
            request: Some(ProtoSubmitOrderRequest::from(&p.request)),
        }
    }
}

/// Decode any `prost::Message` from binary Protobuf bytes, mapping errors to [`GatewayError::Parse`].
pub fn decode_proto<M: Message + Default>(bytes: &[u8]) -> Result<M, GatewayError> {
    quantvibe_trade_gateway_proto::decode_proto(bytes)
        .map_err(|e| GatewayError::Parse(format!("protobuf decode failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_value_proto_roundtrip_zero_float_drift() {
        for raw in ["0", "450.125", "-1234567.000000001", "999999999.999999999"] {
            let dec = FixedDecimal::from_str_exact(raw).unwrap();
            let proto = decimal_from_fixed(dec).unwrap();
            let bytes = encode_proto(&proto);
            let decoded: DecimalValue = decode_proto(&bytes).unwrap();
            let back = FixedDecimal::try_from(decoded).unwrap();
            assert_eq!(back, dec);
            assert_eq!(back.to_string(), raw);
        }

        // Regression test: i32::MIN nanos must return Err rather than panicking in debug builds.
        let min_nanos = DecimalValue {
            units: 0,
            nanos: i32::MIN,
        };
        assert!(decimal_to_fixed(min_nanos).is_err());
        assert!(FixedDecimal::try_from(min_nanos).is_err());
    }

    #[test]
    fn rpc_envelope_binary_roundtrip() {
        let req = PluginRpcRequest {
            protocol_version: "1.0".to_string(),
            request_id: 42,
            plugin_id: "alpaca".to_string(),
            payload: Some(PluginRpcRequestPayload::GetAsset(ProtoGetAssetRequest {
                symbol: "BRK-B".to_string(),
            })),
        };
        let encoded = encode_proto(&req);
        let decoded: PluginRpcRequest = decode_proto(&encoded).unwrap();
        assert_eq!(decoded, req);
    }

    #[test]
    fn market_clock_and_asset_overnight_tag13_binary_roundtrip() {
        let clock = MarketClock {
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
        let proto_clock = ProtoMarketClock::from(clock.clone());
        let decoded_clock: ProtoMarketClock = decode_proto(&encode_proto(&proto_clock)).unwrap();
        assert_eq!(MarketClock::from(decoded_clock), clock);

        let rpc_resp = PluginRpcResponse {
            protocol_version: "1.0".to_string(),
            request_id: 77,
            payload: Some(PluginRpcResponsePayload::Clock(ProtoGetClockResponse {
                clock: Some(proto_clock),
            })),
        };
        let decoded_rpc: PluginRpcResponse = decode_proto(&encode_proto(&rpc_resp)).unwrap();
        assert_eq!(decoded_rpc, rpc_resp);

        let asset = Asset {
            symbol: "BRK-B".to_string(),
            broker_symbol: "BRK.B".to_string(),
            asset_class: AssetClass::UsEquity,
            name: "Berkshire Hathaway Inc. Class B".to_string(),
            exchange: "NYSE".to_string(),
            status: "active".to_string(),
            tradable: true,
            marginable: true,
            shortable: true,
            easy_to_borrow: true,
            fractionable: true,
            overnight_tradable: true,
        };
        let proto_asset = ProtoAsset::from(asset.clone());
        let bytes = encode_proto(&proto_asset);
        let decoded_asset: ProtoAsset = decode_proto(&bytes).unwrap();
        assert!(decoded_asset.overnight_tradable);
        assert_eq!(Asset::from(decoded_asset), asset);
    }
}
