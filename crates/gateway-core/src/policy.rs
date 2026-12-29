//! Deterministic fixed-point (`10^-9`) pre-trade risk & safety policy engine.
//!
//! Enforces:
//! - Live vs Paper isolation + dual live-execution lock
//! - Kill switch (global halt or risk-reducing closes only)
//! - Idempotent `client_order_id` validation & bounded deduplication ledger
//! - Canonical US share-class symbol allowlist / denylist (`BRK.B` <-> `BRK-B`, `BF.B` <-> `BF-B`)
//! - Max order notional, max single-position % of NAV, buying power, and daily loss breaker
//! - Closing over-sell & accidental short-flip prevention (canonical symbol matching)
//! - Short-option collateral exposure (cash-secured puts, naked call rejection by default)
//! - Covered-call share encumbrance (both on opening short calls AND when selling underlying shares)
//! - Extended-hours whole-share `LIMIT` + `DAY` rules

use crate::decimal::FixedDecimal;
use crate::error::GatewayError;
use crate::symbol::{
    canonicalize_symbol, canonicalize_us_share_class_symbol, is_occ_option_symbol,
    option_root_matches_equity, parse_occ_option_symbol,
};
use crate::types::{
    Account, Asset, AssetClass, ExecutionEnvironment, MarketClock, Order, OrderClass, OrderRequest,
    OrderSide, OrderType, Position, PositionIntent, ReplaceOrderRequest, StopLossSpec,
    TakeProfitSpec, TimeInForce,
};
use crate::wash_sale::{
    check_opposite_side_wash_trade_conflict, wash_sale_matches_order, WashSaleCooldown,
    WashSalePolicy,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};

#[cfg(feature = "native")]
fn current_utc_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}

#[cfg(not(feature = "native"))]
fn current_utc_rfc3339() -> String {
    String::new()
}

/// Maximum length of an idempotent `client_order_id`.
pub const MAX_CLIENT_ORDER_ID_LEN: usize = 128;

/// Dual-lock gate required for `ExecutionEnvironment::Live` trading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LiveSafetyLocks {
    /// Lock 1: `QUANT_ALLOW_LIVE_EXECUTION=1`.
    pub allow_live_execution: bool,
    /// Lock 2: `QUANT_CONFIRM_LIVE_EXECUTION=true`.
    pub confirm_live_execution: bool,
}

impl LiveSafetyLocks {
    pub fn is_live_unlocked(self) -> bool {
        self.allow_live_execution && self.confirm_live_execution
    }

    pub fn validate(
        self,
        expected_env: ExecutionEnvironment,
        plugin_env: ExecutionEnvironment,
    ) -> Result<(), GatewayError> {
        if expected_env != plugin_env {
            return Err(GatewayError::LiveExecutionLocked(format!(
                "environment mismatch: gateway configured for {} but plugin runs in {}",
                expected_env.as_str(),
                plugin_env.as_str()
            )));
        }
        if expected_env.is_live() && !self.allow_live_execution {
            return Err(GatewayError::LiveExecutionLocked(
                "live execution locked: QUANT_ALLOW_LIVE_EXECUTION=1 is required".to_string(),
            ));
        }
        if expected_env.is_live() && !self.confirm_live_execution {
            return Err(GatewayError::LiveExecutionLocked(
                "live execution locked: QUANT_CONFIRM_LIVE_EXECUTION=true is required".to_string(),
            ));
        }
        if expected_env.is_live() || plugin_env.is_live() {
            crate::cedar_guard::authorize_cedar_live_execution(
                "gateway",
                self,
                expected_env,
                plugin_env,
                false,
            )?;
        }
        Ok(())
    }
}

/// Runtime emergency kill switch state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchState {
    pub enabled: bool,
    pub reason: String,
    /// When `true`, strictly risk-reducing closing orders may still execute during a halt.
    pub allow_risk_reducing_closes: bool,
    pub updated_at_utc: String,
}

impl Default for KillSwitchState {
    fn default() -> Self {
        Self {
            enabled: false,
            reason: String::new(),
            allow_risk_reducing_closes: false,
            updated_at_utc: current_utc_rfc3339(),
        }
    }
}

/// Deterministic pre-trade risk configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskPolicyConfig {
    pub environment: ExecutionEnvironment,
    pub max_order_notional: FixedDecimal,
    /// Fractional ratio of equity NAV (e.g. `0.25` = 25%).
    pub max_single_position_pct: FixedDecimal,
    /// Maximum tolerated daily loss in USD (positive value, e.g. `2500`).
    pub max_daily_loss: FixedDecimal,
    /// Maximum tolerated peak-to-trough drawdown ratio (e.g. `0.15` = 15%, `0` disables).
    #[serde(default = "default_max_drawdown_pct")]
    pub max_drawdown_pct: FixedDecimal,
    pub max_orders_per_day: usize,
    #[serde(default = "default_true")]
    pub allow_equities: bool,
    pub allow_short_equity: bool,
    pub allow_options: bool,
    pub allow_naked_short_calls: bool,
    pub allow_extended_hours: bool,
    pub allow_fractional_shares: bool,
    /// Optional symbol allowlist (canonicalized automatically: `BRK.B` == `BRK-B`).
    #[serde(default)]
    pub allowed_symbols: Vec<String>,
    /// Optional symbol denylist (canonicalized automatically: `BRK.B` == `BRK-B`).
    #[serde(default)]
    pub blocked_symbols: Vec<String>,
    /// Stage B operator approval gate for opening orders.
    #[serde(default)]
    pub require_approval: bool,
    /// Stage B notional threshold above which opening orders require operator approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_threshold_usd: Option<FixedDecimal>,
    /// Mandatory broker-native bracket protection (`order_class=bracket`, TP + SL, `time_in_force=gtc`)
    /// on opening US equity entries (default `true`, fail-closed against orphaned holdings).
    #[serde(default = "default_true")]
    pub require_bracket_on_entry: bool,
    /// Configurable IRS 30-day wash-sale realized-loss protection (`block` default | `warn` | `off`).
    #[serde(default)]
    pub wash_sale_policy: WashSalePolicy,
    /// Optional permanent hard USD ceiling on total deployed capital (positions + uncovered
    /// short-option collateral + pending open entry orders). `None` = uncapped; never rises
    /// automatically with realized gains or NAV growth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_invested_cap_usd: Option<FixedDecimal>,
}

fn default_true() -> bool {
    true
}

fn default_max_drawdown_pct() -> FixedDecimal {
    FixedDecimal::from_str_exact("0.15").unwrap()
}

impl Default for RiskPolicyConfig {
    fn default() -> Self {
        Self {
            environment: ExecutionEnvironment::Paper,
            max_order_notional: FixedDecimal::from_i64(25_000).unwrap(),
            max_single_position_pct: FixedDecimal::from_str_exact("0.25").unwrap(),
            max_daily_loss: FixedDecimal::from_i64(2_500).unwrap(),
            max_drawdown_pct: default_max_drawdown_pct(),
            max_orders_per_day: 100,
            allow_equities: true,
            allow_short_equity: false,
            allow_options: true,
            allow_naked_short_calls: false,
            allow_extended_hours: true,
            allow_fractional_shares: true,
            allowed_symbols: Vec::new(),
            blocked_symbols: Vec::new(),
            require_approval: false,
            approval_threshold_usd: None,
            require_bracket_on_entry: true,
            wash_sale_policy: WashSalePolicy::Warn,
            target_invested_cap_usd: None,
        }
    }
}

/// Individual policy rule evaluation record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVerdict {
    pub rule_id: String,
    pub passed: bool,
    pub reason: String,
}

/// Complete deterministic policy evaluation output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub canonical_symbol: String,
    pub estimated_notional: Option<FixedDecimal>,
    /// `true` when the order passes hard risk rules but must enter Stage B operator approval queue.
    pub requires_approval: bool,
    pub approval_reason: Option<String>,
    pub verdicts: Vec<PolicyVerdict>,
    pub rejection_reasons: Vec<String>,
}

impl PolicyDecision {
    pub fn into_result(self) -> Result<Self, GatewayError> {
        if self.allowed {
            Ok(self)
        } else {
            Err(GatewayError::PolicyRejected(
                self.rejection_reasons.join("; "),
            ))
        }
    }
}

/// Snapshot of live broker/account state supplied to [`evaluate_pre_trade_policy`].
#[derive(Debug, Clone)]
pub struct PolicyContext {
    pub config: RiskPolicyConfig,
    pub live_locks: LiveSafetyLocks,
    pub plugin_environment: ExecutionEnvironment,
    pub kill_switch: KillSwitchState,
    pub account: Account,
    pub positions: Vec<Position>,
    pub asset: Option<Asset>,
    pub daily_pnl: FixedDecimal,
    pub orders_submitted_today: usize,
    pub reference_price: Option<FixedDecimal>,
    /// Optional US market clock snapshot for session-aware extended/overnight/closed enforcement.
    pub market_clock: Option<MarketClock>,
    /// Live active open orders on the broker for always-ON opposite-side wash-trade cross guard.
    pub open_orders: Vec<Order>,
    /// Optional order ID excluded from opposite-side conflict check (used by `replace_order`).
    pub exclude_order_id: Option<String>,
    /// Active 30-day IRS realized-loss wash-sale cooldowns reconstructed from broker fill history.
    pub wash_sale_cooldowns: Vec<WashSaleCooldown>,
}

/// Validate `client_order_id` syntax (`1..=128` safe ASCII characters).
pub fn validate_client_order_id(cid: &str) -> Result<String, GatewayError> {
    if cid.bytes().any(|b| b.is_ascii_control()) {
        return Err(GatewayError::Validation(
            "client_order_id must not contain ASCII control characters".to_string(),
        ));
    }
    let clean = cid.trim();
    if clean.is_empty() || clean.len() > MAX_CLIENT_ORDER_ID_LEN {
        return Err(GatewayError::Validation(format!(
            "client_order_id must be 1..={MAX_CLIENT_ORDER_ID_LEN} characters"
        )));
    }
    if clean == "." || clean == ".." || clean.contains("..") {
        return Err(GatewayError::Validation(
            "client_order_id must not contain dot-traversal segments".to_string(),
        ));
    }
    if !clean
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(GatewayError::Validation(
            "client_order_id contains disallowed characters (allowed: A-Z, a-z, 0-9, '-', '_', '.', ':')"
                .to_string(),
        ));
    }
    Ok(clean.to_string())
}

fn infer_asset_class(order: &OrderRequest, asset: Option<&Asset>) -> AssetClass {
    if let Some(ref explicit) = order.asset_class {
        return explicit.clone();
    }
    if is_occ_option_symbol(&order.symbol) {
        return AssetClass::UsOption;
    }
    if let Some(a) = asset {
        return a.asset_class.clone();
    }
    AssetClass::UsEquity
}

fn symbol_matches_list(order_symbol: &str, asset_class: &AssetClass, list: &[String]) -> bool {
    let order_canon = canonicalize_symbol(order_symbol);
    let underlying_if_opt = if *asset_class == AssetClass::UsOption {
        parse_occ_option_symbol(&order_canon).ok()
    } else {
        None
    };

    for entry in list {
        let entry_canon = canonicalize_symbol(entry);
        if entry_canon == order_canon {
            return true;
        }
        if let Some(ref parsed) = underlying_if_opt {
            if option_root_matches_equity(&parsed.occ_symbol, &entry_canon) {
                return true;
            }
        }
    }
    false
}

/// Sum signed equity share quantity matching canonical symbol (`BRK.B` <-> `BRK-B`).
fn existing_equity_qty_for_symbol(positions: &[Position], symbol: &str) -> FixedDecimal {
    let target = canonicalize_us_share_class_symbol(symbol);
    let mut total = FixedDecimal::ZERO;
    for pos in positions {
        if pos.asset_class == AssetClass::UsEquity
            && canonicalize_us_share_class_symbol(&pos.symbol) == target
        {
            total = total.saturating_add(pos.qty);
        }
    }
    total
}

/// Sum signed option contract quantity for an exact OCC contract symbol.
fn existing_option_qty_for_contract(positions: &[Position], occ_symbol: &str) -> FixedDecimal {
    let target = canonicalize_symbol(occ_symbol);
    let mut total = FixedDecimal::ZERO;
    for pos in positions {
        if pos.asset_class == AssetClass::UsOption && canonicalize_symbol(&pos.symbol) == target {
            total = total.saturating_add(pos.qty);
        }
    }
    total
}

fn symbol_matches_underlying_root(
    sym_a: &str,
    asset_a: &AssetClass,
    sym_b: &str,
    asset_b: &AssetClass,
) -> bool {
    if *asset_a == AssetClass::UsOption || is_occ_option_symbol(sym_a) {
        if let Ok(parsed_a) = parse_occ_option_symbol(sym_a) {
            return occ_matches_target(&parsed_a, sym_b);
        }
    }
    if *asset_b == AssetClass::UsOption || is_occ_option_symbol(sym_b) {
        if let Ok(parsed_b) = parse_occ_option_symbol(sym_b) {
            return occ_matches_target(&parsed_b, sym_a);
        }
    }
    canonicalize_symbol(sym_a) == canonicalize_symbol(sym_b)
}

fn occ_matches_target(parsed: &crate::ParsedOccOption, equity_or_occ: &str) -> bool {
    if is_occ_option_symbol(equity_or_occ) {
        parse_occ_option_symbol(equity_or_occ)
            .map(|target_opt| {
                parsed.underlying == target_opt.underlying
                    || option_root_matches_equity(&parsed.occ_symbol, &target_opt.underlying)
                    || option_root_matches_equity(&target_opt.occ_symbol, &parsed.underlying)
            })
            .unwrap_or(false)
    } else {
        option_root_matches_equity(&parsed.occ_symbol, equity_or_occ)
    }
}

fn canonical_position_net_key(asset_class: &AssetClass, symbol: &str) -> String {
    if *asset_class == AssetClass::UsOption {
        let occ = parse_occ_option_symbol(symbol)
            .map(|p| p.occ_symbol)
            .unwrap_or_else(|_| symbol.trim().to_ascii_uppercase());
        format!("opt:{occ}")
    } else {
        format!("eq:{}", canonicalize_us_share_class_symbol(symbol))
    }
}

fn oco_group_id_with_inherited<'a>(
    order: &'a Order,
    inherited_parent_id: Option<&'a str>,
) -> Option<&'a str> {
    inherited_parent_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            order
                .parent_order_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            (order.order_class == OrderClass::Oco && !order.id.trim().is_empty())
                .then_some(order.id.trim())
        })
}

struct EffectiveOpenOrder<'a> {
    order: &'a Order,
    rem_qty: Option<FixedDecimal>,
    inherited_parent_id: Option<&'a str>,
}

fn order_remaining_qty(ord: &Order) -> Result<Option<FixedDecimal>, String> {
    match ord.qty {
        Some(q) => {
            let rem = q
                .checked_sub(ord.filled_qty)
                .map_err(|_| format!("open order {} remaining qty overflow", ord.id))?;
            Ok(Some(rem.max_val(FixedDecimal::ZERO)))
        }
        None => Ok(None),
    }
}

fn collect_opposite_side_filled_qty<'a>(
    legs: &'a [Order],
    parent_side: OrderSide,
    seen_ids: &mut std::collections::BTreeSet<&'a str>,
) -> FixedDecimal {
    legs.iter().fold(FixedDecimal::ZERO, |acc, leg| {
        let leg_id = leg.id.trim();
        if !leg_id.is_empty() && !seen_ids.insert(leg_id) {
            return acc;
        }
        let own = if leg.side != parent_side && leg.filled_qty.is_positive() {
            leg.filled_qty
        } else {
            FixedDecimal::ZERO
        };
        let nested = if leg.legs.is_empty() {
            FixedDecimal::ZERO
        } else {
            collect_opposite_side_filled_qty(&leg.legs, parent_side, seen_ids)
        };
        acc.saturating_add(own).saturating_add(nested)
    })
}

fn is_contingent_held_leg(leg: &Order) -> bool {
    leg.raw_status.trim().eq_ignore_ascii_case("held")
}

/// Flatten top-level open orders together with nested contingent legs so partially filled
/// `Bracket`/`Oto` exits encumber up to `parent.filled_qty - opposite_sibling_filled_qty`,
/// while completely unfilled `Bracket`/`Oto` `Held` legs remain excluded.
fn collect_effective_open_orders<'a>(
    open_orders: &'a [Order],
    fail_on_overflow: bool,
) -> Result<Vec<EffectiveOpenOrder<'a>>, String> {
    let mut out: Vec<Option<EffectiveOpenOrder<'a>>> = Vec::new();
    let mut seen_idx: std::collections::BTreeMap<&'a str, usize> =
        std::collections::BTreeMap::new();

    for ord in open_orders {
        if ord.status.is_terminal() {
            continue;
        }
        let rem_qty = match order_remaining_qty(ord) {
            Ok(v) => v,
            Err(e) if fail_on_overflow => return Err(e),
            Err(_) => None,
        };
        let id = ord.id.trim();
        if !id.is_empty() && seen_idx.contains_key(id) {
            continue;
        }
        let idx = out.len();
        out.push(Some(EffectiveOpenOrder {
            order: ord,
            rem_qty,
            inherited_parent_id: None,
        }));
        if !id.is_empty() {
            seen_idx.insert(id, idx);
        }
    }

    for ord in open_orders {
        if !ord.legs.is_empty() {
            collect_nested_open_legs(ord, None, None, fail_on_overflow, &mut seen_idx, &mut out)?;
        }
    }

    Ok(out.into_iter().flatten().collect())
}

fn collect_nested_open_legs<'a>(
    parent: &'a Order,
    parent_cap: Option<FixedDecimal>,
    inherited_parent_id: Option<&'a str>,
    fail_on_overflow: bool,
    seen_idx: &mut std::collections::BTreeMap<&'a str, usize>,
    out: &mut Vec<Option<EffectiveOpenOrder<'a>>>,
) -> Result<(), String> {
    let is_entry_order = parent
        .parent_order_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
        && inherited_parent_id.is_none();

    let next_cap =
        if is_entry_order && matches!(parent.order_class, OrderClass::Bracket | OrderClass::Oto) {
            let mut seen_ids = std::collections::BTreeSet::new();
            let parent_id = parent.id.trim();
            if !parent_id.is_empty() {
                seen_ids.insert(parent_id);
            }
            let sibling_filled =
                collect_opposite_side_filled_qty(&parent.legs, parent.side, &mut seen_ids);
            let remaining_parent_filled = parent
                .filled_qty
                .checked_sub(sibling_filled)
                .unwrap_or(FixedDecimal::ZERO)
                .max_val(FixedDecimal::ZERO);
            Some(match parent_cap {
                Some(c) => c.min_val(remaining_parent_filled),
                None => remaining_parent_filled,
            })
        } else {
            parent_cap
        };

    let group_parent_id = inherited_parent_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            parent
                .parent_order_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            let id = parent.id.trim();
            (!id.is_empty()).then_some(id)
        });

    for leg in &parent.legs {
        if leg.status.is_terminal() {
            if !leg.legs.is_empty() {
                collect_nested_open_legs(
                    leg,
                    next_cap,
                    group_parent_id,
                    fail_on_overflow,
                    seen_idx,
                    out,
                )?;
            }
            continue;
        }

        let leg_id = leg.id.trim();
        let existing_idx_opt = (!leg_id.is_empty())
            .then(|| seen_idx.get(leg_id).copied())
            .flatten();
        if let Some(existing_idx) = existing_idx_opt {
            if let Some(existing) = out[existing_idx].as_mut() {
                if existing.inherited_parent_id.is_none() {
                    existing.inherited_parent_id = group_parent_id;
                }
                if let Some(cap) = next_cap {
                    if is_contingent_held_leg(leg)
                        || leg.side != parent.side
                        || leg
                            .parent_order_id
                            .as_deref()
                            .is_some_and(|s| !s.trim().is_empty())
                    {
                        if !cap.is_positive() {
                            out[existing_idx] = None;
                        } else {
                            let capped = existing.rem_qty.map(|r| r.min_val(cap)).unwrap_or(cap);
                            if capped.is_positive() {
                                existing.rem_qty = Some(capped);
                            } else {
                                out[existing_idx] = None;
                            }
                        }
                    }
                }
            }
            if !leg.legs.is_empty() {
                collect_nested_open_legs(
                    leg,
                    next_cap,
                    group_parent_id,
                    fail_on_overflow,
                    seen_idx,
                    out,
                )?;
            }
            continue;
        }

        if matches!(next_cap, Some(cap) if !cap.is_positive()) {
            if !leg.legs.is_empty() {
                collect_nested_open_legs(
                    leg,
                    next_cap,
                    group_parent_id,
                    fail_on_overflow,
                    seen_idx,
                    out,
                )?;
            }
            continue;
        }

        let raw_rem = match order_remaining_qty(leg) {
            Ok(v) => v,
            Err(e) if fail_on_overflow => return Err(e),
            Err(_) => None,
        };
        let eff_rem = match next_cap {
            Some(cap) => {
                let capped = raw_rem.map(|r| r.min_val(cap)).unwrap_or(cap);
                if !capped.is_positive() {
                    if !leg.legs.is_empty() {
                        collect_nested_open_legs(
                            leg,
                            next_cap,
                            group_parent_id,
                            fail_on_overflow,
                            seen_idx,
                            out,
                        )?;
                    }
                    continue;
                }
                Some(capped)
            }
            None => raw_rem,
        };
        let idx = out.len();
        out.push(Some(EffectiveOpenOrder {
            order: leg,
            rem_qty: eff_rem,
            inherited_parent_id: group_parent_id,
        }));
        if !leg_id.is_empty() {
            seen_idx.insert(leg_id, idx);
        }
        if !leg.legs.is_empty() {
            collect_nested_open_legs(
                leg,
                next_cap,
                group_parent_id,
                fail_on_overflow,
                seen_idx,
                out,
            )?;
        }
    }
    Ok(())
}

/// Tracks remaining held quantities while scanning non-terminal open orders so cumulative
/// independent closing orders cannot all claim the same underlying position, while sibling
/// legs sharing a non-empty `parent_order_id` (bracket/OCO exits) do not double-consume it.
struct OpenOrderNetter {
    remaining_qty: std::collections::BTreeMap<String, FixedDecimal>,
    oco_seen_max: std::collections::BTreeMap<(String, String, u8), FixedDecimal>,
}

impl OpenOrderNetter {
    fn from_positions(positions: &[Position]) -> Self {
        let mut remaining_qty = std::collections::BTreeMap::new();
        for pos in positions {
            if pos.qty == FixedDecimal::ZERO {
                continue;
            }
            let key = canonical_position_net_key(&pos.asset_class, &pos.symbol);
            let entry = remaining_qty.entry(key).or_insert(FixedDecimal::ZERO);
            *entry = entry.saturating_add(pos.qty);
        }
        Self {
            remaining_qty,
            oco_seen_max: std::collections::BTreeMap::new(),
        }
    }

    /// Returns the portion of `rem_qty` that is NOT covered by remaining held position quantity.
    fn opening_qty_for_order_with_group(
        &mut self,
        ord: &Order,
        rem_qty: FixedDecimal,
        inherited_parent_id: Option<&str>,
    ) -> FixedDecimal {
        if !rem_qty.is_positive() {
            return FixedDecimal::ZERO;
        }
        if matches!(
            ord.position_intent,
            Some(PositionIntent::BuyToOpen | PositionIntent::SellToOpen)
        ) {
            return rem_qty;
        }
        if (matches!(ord.position_intent, Some(PositionIntent::SellToClose))
            && ord.side != OrderSide::Sell)
            || (matches!(ord.position_intent, Some(PositionIntent::BuyToClose))
                && ord.side != OrderSide::Buy)
        {
            return rem_qty;
        }

        let sym_key = canonical_position_net_key(&ord.asset_class, &ord.symbol);
        let side_disc = match ord.side {
            OrderSide::Buy => 0u8,
            OrderSide::Sell => 1u8,
        };
        let parent_key = oco_group_id_with_inherited(ord, inherited_parent_id)
            .map(|pid| (pid.to_string(), sym_key.clone(), side_disc));
        let prev_oco_seen = parent_key
            .as_ref()
            .and_then(|k| self.oco_seen_max.get(k).copied())
            .unwrap_or(FixedDecimal::ZERO);
        if rem_qty <= prev_oco_seen {
            return FixedDecimal::ZERO;
        }
        let incremental = rem_qty.checked_sub(prev_oco_seen).unwrap_or(rem_qty);

        let held = self
            .remaining_qty
            .entry(sym_key)
            .or_insert(FixedDecimal::ZERO);
        let newly_closed = match ord.side {
            OrderSide::Sell if held.is_positive() => {
                let closed = if *held < incremental {
                    *held
                } else {
                    incremental
                };
                *held = held.checked_sub(closed).unwrap_or(FixedDecimal::ZERO);
                closed
            }
            OrderSide::Buy if held.is_negative() => {
                let short_abs = held.abs().unwrap_or(FixedDecimal::ZERO);
                let closed = if short_abs < incremental {
                    short_abs
                } else {
                    incremental
                };
                *held = held.saturating_add(closed);
                closed
            }
            _ => FixedDecimal::ZERO,
        };

        if let Some(k) = parent_key {
            self.oco_seen_max.insert(k, prev_oco_seen.max_val(rem_qty));
        }

        incremental
            .checked_sub(newly_closed)
            .unwrap_or(incremental)
            .max_val(FixedDecimal::ZERO)
    }
}

/// Total underlying shares already encumbered by short call option positions and non-terminal
/// opening short call orders on the same canonical underlying.
fn encumbered_short_call_shares(
    positions: &[Position],
    open_orders: &[Order],
    exclude_order_id: Option<&str>,
    equity_or_occ: &str,
) -> FixedDecimal {
    let mut encumbered = FixedDecimal::ZERO;
    let hundred = FixedDecimal::HUNDRED;
    let max_dec = FixedDecimal::from_scaled_nanos(i128::MAX);
    for pos in positions {
        if pos.asset_class != AssetClass::UsOption || !pos.qty.is_negative() {
            continue;
        }
        let Ok(parsed) = parse_occ_option_symbol(&pos.symbol) else {
            continue;
        };
        if parsed.option_type != "CALL" || !occ_matches_target(&parsed, equity_or_occ) {
            continue;
        }
        let shares = pos
            .qty
            .abs()
            .and_then(|abs_contracts| abs_contracts.checked_mul(hundred))
            .unwrap_or(max_dec);
        encumbered = encumbered.checked_add(shares).unwrap_or(max_dec);
    }

    let mut netter = OpenOrderNetter::from_positions(positions);
    let effective_orders = collect_effective_open_orders(open_orders, false)
        .expect("collect_effective_open_orders with fail_on_overflow=false is infallible");
    for effective in effective_orders {
        let ord = effective.order;
        // Fail-closed: only exclude `exclude_order_id` itself, not OCO siblings that callers do not separately account for.
        if exclude_order_id
            .map(str::trim)
            .is_some_and(|ex| !ex.is_empty() && ex == ord.id.trim())
        {
            continue;
        }
        if ord.asset_class != AssetClass::UsOption || ord.side != OrderSide::Sell {
            continue;
        }
        let Ok(parsed) = parse_occ_option_symbol(&ord.symbol) else {
            continue;
        };
        if parsed.option_type != "CALL" || !occ_matches_target(&parsed, equity_or_occ) {
            continue;
        }
        let Some(rem_qty) = effective.rem_qty.filter(|q| q.is_positive()) else {
            continue;
        };
        let opening_contracts =
            netter.opening_qty_for_order_with_group(ord, rem_qty, effective.inherited_parent_id);
        if opening_contracts.is_positive() {
            let shares = opening_contracts.checked_mul(hundred).unwrap_or(max_dec);
            encumbered = encumbered.checked_add(shares).unwrap_or(max_dec);
        }
    }
    encumbered
}

/// Subtract up to `shares_equiv` of unencumbered long underlying shares matching `occ_symbol`
/// and return the uncovered short-call share count.
fn consume_covered_call_shares(
    free_long_shares: &mut std::collections::BTreeMap<String, FixedDecimal>,
    occ_symbol: &str,
    shares_equiv: FixedDecimal,
) -> Result<FixedDecimal, String> {
    let mut remaining = shares_equiv;
    for (eq_sym, avail) in free_long_shares.iter_mut() {
        if remaining == FixedDecimal::ZERO {
            break;
        }
        if *avail <= FixedDecimal::ZERO || !option_root_matches_equity(occ_symbol, eq_sym) {
            continue;
        }
        let used = if *avail < remaining {
            *avail
        } else {
            remaining
        };
        *avail = avail
            .checked_sub(used)
            .map_err(|_| "covered-call share accounting overflow".to_string())?;
        remaining = remaining
            .checked_sub(used)
            .map_err(|_| "covered-call share accounting overflow".to_string())?;
    }
    Ok(remaining)
}

fn is_explicit_closing_order(ord: &Order) -> bool {
    (matches!(ord.position_intent, Some(PositionIntent::SellToClose))
        && ord.side == OrderSide::Sell)
        || (matches!(ord.position_intent, Some(PositionIntent::BuyToClose))
            && ord.side == OrderSide::Buy)
}

fn is_unpriced_closing_order_type(ord: &Order) -> bool {
    matches!(ord.asset_class, AssetClass::UsEquity | AssetClass::UsOption)
        && matches!(ord.order_type, OrderType::Market | OrderType::TrailingStop)
        && is_explicit_closing_order(ord)
}

fn position_unit_mark_price(positions: &[Position], ord: &Order) -> Option<FixedDecimal> {
    let target_key = canonical_position_net_key(&ord.asset_class, &ord.symbol);
    let mult = if ord.asset_class == AssetClass::UsOption {
        FixedDecimal::HUNDRED
    } else {
        FixedDecimal::ONE
    };
    positions
        .iter()
        .filter(|p| canonical_position_net_key(&p.asset_class, &p.symbol) == target_key)
        .filter_map(|p| {
            if p.current_price.is_positive() {
                Some(p.current_price)
            } else if !p.qty.is_zero() {
                let abs_mv = p.market_value.abs().ok().filter(|v| v.is_positive())?;
                let denom = p.qty.abs().ok()?.checked_mul(mult).ok()?;
                abs_mv.checked_div(denom).ok().filter(|px| px.is_positive())
            } else {
                None
            }
        })
        .next()
}

fn find_excluded_oco_group(
    orders: &[Order],
    excluded_id: &str,
    target_key: &str,
    side: OrderSide,
    inherited_parent_id: Option<&str>,
) -> Option<String> {
    for ord in orders {
        let ord_id = ord.id.trim();
        if ord_id == excluded_id
            && ord.side == side
            && canonical_position_net_key(&ord.asset_class, &ord.symbol) == target_key
        {
            return oco_group_id_with_inherited(ord, inherited_parent_id).map(str::to_string);
        }
        if !ord.legs.is_empty() {
            let next_parent = inherited_parent_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    ord.parent_order_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .or_else(|| (!ord_id.is_empty()).then_some(ord_id));
            if let Some(found) =
                find_excluded_oco_group(&ord.legs, excluded_id, target_key, side, next_parent)
            {
                return Some(found);
            }
        }
    }
    None
}

/// Total non-terminal open closing quantity on `open_orders` matching `(asset_class, symbol, side)`,
/// excluding `exclude_order_id` and deduplicating OCO/bracket siblings sharing a `parent_order_id`.
pub fn sibling_deduped_open_closing_qty(
    open_orders: &[Order],
    exclude_order_id: Option<&str>,
    asset_class: &AssetClass,
    symbol: &str,
    side: OrderSide,
) -> FixedDecimal {
    let target_key = canonical_position_net_key(asset_class, symbol);
    let effective_orders = collect_effective_open_orders(open_orders, false)
        .expect("collect_effective_open_orders with fail_on_overflow=false is infallible");
    let excluded_id = exclude_order_id.map(str::trim).filter(|s| !s.is_empty());
    let excluded_parent = excluded_id.and_then(|ex| {
        effective_orders
            .iter()
            .find_map(|effective| {
                let ord = effective.order;
                (ord.id.trim() == ex
                    && ord.side == side
                    && canonical_position_net_key(&ord.asset_class, &ord.symbol) == target_key)
                    .then(|| oco_group_id_with_inherited(ord, effective.inherited_parent_id))
                    .flatten()
                    .map(str::to_string)
            })
            .or_else(|| find_excluded_oco_group(open_orders, ex, &target_key, side, None))
    });

    let mut unlinked = FixedDecimal::ZERO;
    let mut by_parent: std::collections::BTreeMap<String, FixedDecimal> =
        std::collections::BTreeMap::new();
    for effective in effective_orders {
        let ord = effective.order;
        if ord.side != side {
            continue;
        }
        if excluded_id.is_some_and(|ex| ex == ord.id.trim()) {
            continue;
        }
        if matches!(
            ord.position_intent,
            Some(PositionIntent::BuyToOpen | PositionIntent::SellToOpen)
        ) {
            continue;
        }
        if canonical_position_net_key(&ord.asset_class, &ord.symbol) != target_key {
            continue;
        }
        let Some(rem_qty) = effective.rem_qty.filter(|q| q.is_positive()) else {
            continue;
        };
        if let Some(pid) = oco_group_id_with_inherited(ord, effective.inherited_parent_id) {
            if excluded_parent.as_deref() == Some(pid) {
                continue;
            }
            let entry = by_parent
                .entry(pid.to_string())
                .or_insert(FixedDecimal::ZERO);
            *entry = entry.max_val(rem_qty);
        } else {
            unlinked = unlinked.saturating_add(rem_qty);
        }
    }
    by_parent
        .into_values()
        .fold(unlinked, |acc, q| acc.saturating_add(q))
}

fn available_position_qty_after_open_closes(
    existing_signed: FixedDecimal,
    open_orders: &[Order],
    exclude_order_id: Option<&str>,
    asset_class: &AssetClass,
    symbol: &str,
    side: OrderSide,
) -> FixedDecimal {
    let open_closing =
        sibling_deduped_open_closing_qty(open_orders, exclude_order_id, asset_class, symbol, side);
    match side {
        OrderSide::Sell if existing_signed.is_positive() => existing_signed
            .checked_sub(open_closing)
            .unwrap_or(FixedDecimal::ZERO)
            .max_val(FixedDecimal::ZERO),
        OrderSide::Buy if existing_signed.is_negative() => existing_signed
            .abs()
            .unwrap_or(FixedDecimal::ZERO)
            .checked_sub(open_closing)
            .unwrap_or(FixedDecimal::ZERO)
            .max_val(FixedDecimal::ZERO),
        _ => FixedDecimal::ZERO,
    }
}

/// Compute total deployed capital in fixed-point USD across open `positions` (long market value,
/// short non-option gross notional, and uncovered short-option collateral without double-counting
/// covered-call equity shares) plus non-terminal opening `open_orders`.
pub fn compute_current_invested_usd(
    positions: &[Position],
    open_orders: &[Order],
    exclude_order_id: Option<&str>,
) -> Result<FixedDecimal, String> {
    compute_invested_usd_impl(positions, open_orders, exclude_order_id, None, true)
}

fn existing_exposure_for_underlying_root(
    positions: &[Position],
    open_orders: &[Order],
    exclude_order_id: Option<&str>,
    asset_class: &AssetClass,
    canonical_symbol: &str,
) -> Result<FixedDecimal, String> {
    compute_invested_usd_impl(
        positions,
        open_orders,
        exclude_order_id,
        Some((asset_class, canonical_symbol)),
        true,
    )
}

fn compute_invested_usd_impl(
    positions: &[Position],
    open_orders: &[Order],
    exclude_order_id: Option<&str>,
    underlying_filter: Option<(&AssetClass, &str)>,
    fail_closed_on_missing_pos_mark: bool,
) -> Result<FixedDecimal, String> {
    let matches_target = |sym: &str, ac: &AssetClass| -> bool {
        match underlying_filter {
            Some((t_ac, t_sym)) => symbol_matches_underlying_root(sym, ac, t_sym, t_ac),
            None => true,
        }
    };
    let mut free_long_shares: std::collections::BTreeMap<String, FixedDecimal> =
        std::collections::BTreeMap::new();
    for pos in positions {
        if pos.asset_class == AssetClass::UsEquity
            && pos.qty.is_positive()
            && matches_target(&pos.symbol, &pos.asset_class)
        {
            let canon = canonicalize_us_share_class_symbol(&pos.symbol);
            let entry = free_long_shares.entry(canon).or_insert(FixedDecimal::ZERO);
            *entry = entry
                .checked_add(pos.qty)
                .map_err(|_| "long equity share quantity overflow".to_string())?;
        }
    }

    let mut total = FixedDecimal::ZERO;
    let mut short_call_positions: Vec<(crate::ParsedOccOption, FixedDecimal, FixedDecimal, &str)> =
        Vec::new();
    for pos in positions {
        if pos.qty == FixedDecimal::ZERO || !matches_target(&pos.symbol, &pos.asset_class) {
            continue;
        }
        let mult = if pos.asset_class == AssetClass::UsOption {
            FixedDecimal::HUNDRED
        } else {
            FixedDecimal::ONE
        };
        let raw_mv = pos
            .market_value
            .abs()
            .map_err(|_| format!("position {} market_value overflow", pos.symbol))?;
        let abs_mv = if raw_mv.is_positive() {
            raw_mv
        } else {
            let abs_qty = pos
                .qty
                .abs()
                .map_err(|_| format!("position {} qty overflow", pos.symbol))?;
            let abs_px = pos
                .current_price
                .abs()
                .map_err(|_| format!("position {} price overflow", pos.symbol))?;
            abs_qty
                .checked_mul(abs_px)
                .and_then(|v| v.checked_mul(mult))
                .map_err(|_| format!("position {} notional overflow", pos.symbol))?
        };
        if pos.asset_class == AssetClass::UsOption && pos.qty.is_negative() {
            let parsed = parse_occ_option_symbol(&pos.symbol).map_err(|_| {
                format!(
                    "unable to compute short option collateral for unparseable OCC symbol {:?}",
                    pos.symbol
                )
            })?;
            let abs_contracts = pos
                .qty
                .abs()
                .map_err(|_| format!("position {} qty overflow", pos.symbol))?;
            let shares_equiv = abs_contracts
                .checked_mul(FixedDecimal::HUNDRED)
                .map_err(|_| format!("position {} share-equivalent overflow", pos.symbol))?;
            if parsed.option_type == "PUT" {
                let strike_col = parsed
                    .strike
                    .checked_mul(shares_equiv)
                    .map_err(|_| format!("position {} put collateral overflow", pos.symbol))?;
                total = total
                    .checked_add(abs_mv.max_val(strike_col))
                    .map_err(|_| "total deployed capital overflow".to_string())?;
            } else {
                short_call_positions.push((parsed, shares_equiv, abs_mv, &pos.symbol));
            }
        } else {
            if !abs_mv.is_positive() {
                if fail_closed_on_missing_pos_mark {
                    return Err(format!(
                        "position {} lacks positive market_value or current_price for exposure/cap check",
                        pos.symbol
                    ));
                }
                continue;
            }
            total = total
                .checked_add(abs_mv)
                .map_err(|_| "total deployed capital overflow".to_string())?;
        }
    }

    short_call_positions.sort_by(|a, b| {
        b.0.strike
            .cmp(&a.0.strike)
            .then_with(|| a.0.occ_symbol.cmp(&b.0.occ_symbol))
    });
    for (parsed, shares_equiv, abs_mv, sym) in short_call_positions {
        let uncovered =
            consume_covered_call_shares(&mut free_long_shares, &parsed.occ_symbol, shares_equiv)?;
        if uncovered.is_positive() {
            let strike_col = parsed
                .strike
                .checked_mul(uncovered)
                .map_err(|_| format!("position {sym} call collateral overflow"))?;
            total = total
                .checked_add(strike_col.max_val(abs_mv))
                .map_err(|_| "total deployed capital overflow".to_string())?;
        }
    }

    let mut netter = OpenOrderNetter::from_positions(positions);
    for effective in collect_effective_open_orders(open_orders, true)? {
        let ord = effective.order;
        if !matches_target(&ord.symbol, &ord.asset_class) {
            continue;
        }
        if exclude_order_id
            .map(str::trim)
            .is_some_and(|ex| !ex.is_empty() && ex == ord.id.trim())
        {
            continue;
        }
        let opening_qty = match effective.rem_qty {
            Some(rem) => {
                let open_q = netter.opening_qty_for_order_with_group(
                    ord,
                    rem,
                    effective.inherited_parent_id,
                );
                if !open_q.is_positive() {
                    continue;
                }
                Some(open_q)
            }
            None => None,
        };
        let ord_exposure = if ord.asset_class == AssetClass::UsOption && ord.side == OrderSide::Sell
        {
            let qty = opening_qty.ok_or_else(|| {
                format!(
                    "pending short option order {} missing remaining qty",
                    ord.id
                )
            })?;
            let parsed = parse_occ_option_symbol(&ord.symbol).map_err(|_| {
                format!(
                    "pending short option order {} has unparseable OCC symbol {:?}",
                    ord.id, ord.symbol
                )
            })?;
            let shares_equiv = qty
                .checked_mul(FixedDecimal::HUNDRED)
                .map_err(|_| format!("open order {} share-equivalent overflow", ord.id))?;
            if parsed.option_type == "PUT" {
                let strike_col = parsed
                    .strike
                    .checked_mul(shares_equiv)
                    .map_err(|_| format!("open order {} put collateral overflow", ord.id))?;
                let prem = match ord.limit_price.or(ord.stop_price) {
                    Some(p) => p
                        .abs()
                        .and_then(|v| v.checked_mul(shares_equiv))
                        .map_err(|_| format!("open order {} put premium overflow", ord.id))?,
                    None => FixedDecimal::ZERO,
                };
                strike_col.max_val(prem)
            } else {
                let uncovered = consume_covered_call_shares(
                    &mut free_long_shares,
                    &parsed.occ_symbol,
                    shares_equiv,
                )?;
                if uncovered.is_positive() {
                    let strike_col = parsed
                        .strike
                        .checked_mul(uncovered)
                        .map_err(|_| format!("open order {} call collateral overflow", ord.id))?;
                    let px_opt = ord.limit_price.or(ord.stop_price).or_else(|| {
                        if is_unpriced_closing_order_type(ord) {
                            position_unit_mark_price(positions, ord)
                        } else {
                            None
                        }
                    });
                    if let Some(px) = px_opt {
                        let prem = px
                            .abs()
                            .and_then(|v| v.checked_mul(shares_equiv))
                            .map_err(|_| format!("open order {} call premium overflow", ord.id))?;
                        strike_col.max_val(prem)
                    } else if is_unpriced_closing_order_type(ord) {
                        strike_col
                    } else {
                        return Err(format!(
                            "pending uncovered short call order {} lacks limit/stop price for target_invested_cap_usd check",
                            ord.id
                        ));
                    }
                } else {
                    FixedDecimal::ZERO
                }
            }
        } else if let Some(notional) = ord.notional {
            let abs_n = notional
                .abs()
                .map_err(|_| format!("open order {} notional overflow", ord.id))?;
            if ord.filled_qty.is_positive() {
                if let Some(fill_px) = ord.filled_avg_price.and_then(|p| p.abs().ok()) {
                    let filled_val = ord
                        .filled_qty
                        .checked_mul(fill_px)
                        .map_err(|_| format!("open order {} filled value overflow", ord.id))?;
                    abs_n
                        .checked_sub(filled_val)
                        .unwrap_or(FixedDecimal::ZERO)
                        .max_val(FixedDecimal::ZERO)
                } else {
                    abs_n
                }
            } else {
                abs_n
            }
        } else if let (Some(q), Some(px)) = (
            opening_qty,
            ord.limit_price
                .or(ord.stop_price)
                .or(ord.filled_avg_price)
                .or_else(|| {
                    if is_unpriced_closing_order_type(ord) {
                        position_unit_mark_price(positions, ord)
                    } else {
                        None
                    }
                }),
        ) {
            let mult = if ord.asset_class == AssetClass::UsOption {
                FixedDecimal::HUNDRED
            } else {
                FixedDecimal::ONE
            };
            q.checked_mul(
                px.abs()
                    .map_err(|_| format!("open order {} price overflow", ord.id))?,
            )
            .and_then(|v| v.checked_mul(mult))
            .map_err(|_| format!("open order {} notional overflow", ord.id))?
        } else if opening_qty.is_some() && is_unpriced_closing_order_type(ord) {
            // Unpriced Market/TrailingStop explicit closing order whose position already snapped
            // to zero or lacks a live mark must not wedge the entire account.
            FixedDecimal::ZERO
        } else {
            return Err(format!(
                "pending opening order {} lacks notional/price for target_invested_cap_usd check",
                ord.id
            ));
        };

        total = total
            .checked_add(ord_exposure)
            .map_err(|_| "total deployed capital overflow".to_string())?;
    }

    Ok(total)
}

/// Determine whether an order strictly reduces existing risk exposure (without flipping sides),
/// accounting for sibling-deduped non-terminal closing orders already open on the broker.
fn is_strictly_risk_reducing(
    order: &OrderRequest,
    asset_class: &AssetClass,
    positions: &[Position],
    open_orders: &[Order],
    exclude_order_id: Option<&str>,
) -> bool {
    let qty = match order.qty {
        Some(q) if q.is_positive() => q,
        _ => return false,
    };
    let existing = if *asset_class == AssetClass::UsOption {
        existing_option_qty_for_contract(positions, &order.symbol)
    } else {
        existing_equity_qty_for_symbol(positions, &order.symbol)
    };
    let avail = available_position_qty_after_open_closes(
        existing,
        open_orders,
        exclude_order_id,
        asset_class,
        &order.symbol,
        order.side,
    );

    match order.side {
        OrderSide::Sell => {
            !matches!(order.position_intent, Some(PositionIntent::SellToOpen))
                && existing.is_positive()
                && avail.is_positive()
                && qty <= avail
        }
        OrderSide::Buy => {
            !matches!(order.position_intent, Some(PositionIntent::BuyToOpen))
                && existing.is_negative()
                && avail.is_positive()
                && qty <= avail
        }
    }
}

impl PolicyContext {
    pub fn strictly_reduces_risk(&self, order: &OrderRequest) -> bool {
        is_strictly_risk_reducing(
            order,
            &infer_asset_class(order, self.asset.as_ref()),
            &self.positions,
            &self.open_orders,
            self.exclude_order_id.as_deref(),
        )
    }
}

/// Run the full deterministic pre-trade risk & safety policy engine.
pub fn evaluate_pre_trade_policy(order: &OrderRequest, ctx: &PolicyContext) -> PolicyDecision {
    let mut verdicts: Vec<PolicyVerdict> = Vec::new();
    let mut rejections: Vec<String> = Vec::new();

    let mut record = |rule_id: &str, passed: bool, reason: String| {
        if !passed {
            rejections.push(format!("[{rule_id}] {reason}"));
        }
        verdicts.push(PolicyVerdict {
            rule_id: rule_id.to_string(),
            passed,
            reason,
        });
    };

    let canonical_symbol = canonicalize_symbol(&order.symbol);
    let asset_class = infer_asset_class(order, ctx.asset.as_ref());

    // 1. Live vs Paper isolation + dual live-execution safety lock
    match ctx
        .live_locks
        .validate(ctx.config.environment, ctx.plugin_environment)
    {
        Ok(()) => record(
            "live_paper_isolation",
            true,
            format!("environment {} verified", ctx.config.environment.as_str()),
        ),
        Err(e) => record("live_paper_isolation", false, e.to_string()),
    }
    if ctx.account.environment != ctx.config.environment {
        record(
            "account_environment_match",
            false,
            format!(
                "account environment {} does not match policy environment {}",
                ctx.account.environment.as_str(),
                ctx.config.environment.as_str()
            ),
        );
    }

    // 2. Idempotent client_order_id validation
    match validate_client_order_id(&order.client_order_id) {
        Ok(_) => record(
            "client_order_id",
            true,
            "valid idempotent client_order_id".to_string(),
        ),
        Err(e) => record("client_order_id", false, e.to_string()),
    }

    // 3. Broker account health fail-closed
    let acct_active = ctx.account.status.trim().eq_ignore_ascii_case("ACTIVE");
    if !acct_active
        || ctx.account.trading_blocked
        || ctx.account.account_blocked
        || ctx.account.trade_suspended_by_user
    {
        record(
            "account_health",
            false,
            format!(
                "account unhealthy (status={}, trading_blocked={}, account_blocked={}, trade_suspended_by_user={})",
                ctx.account.status,
                ctx.account.trading_blocked,
                ctx.account.account_blocked,
                ctx.account.trade_suspended_by_user
            ),
        );
    } else {
        record(
            "account_health",
            true,
            "account active and tradable".to_string(),
        );
    }

    let risk_reducing = ctx.strictly_reduces_risk(order);

    // 4. Kill switch
    if ctx.kill_switch.enabled {
        if ctx.kill_switch.allow_risk_reducing_closes && risk_reducing {
            record(
                "kill_switch",
                true,
                "kill switch active, allowing strictly risk-reducing close".to_string(),
            );
        } else {
            let reason = if ctx.kill_switch.reason.is_empty() {
                "kill switch is enabled".to_string()
            } else {
                format!("kill switch is enabled: {}", ctx.kill_switch.reason)
            };
            record("kill_switch", false, reason);
        }
    } else {
        record("kill_switch", true, "kill switch disarmed".to_string());
    }

    // 5. Symbol allowlist / denylist with canonical US share-class matching (`BRK.B` == `BRK-B`)
    if canonical_symbol.is_empty() {
        record(
            "symbol_valid",
            false,
            "symbol must not be empty".to_string(),
        );
    } else {
        if !ctx.config.blocked_symbols.is_empty()
            && symbol_matches_list(&canonical_symbol, &asset_class, &ctx.config.blocked_symbols)
        {
            record(
                "symbol_denylist",
                false,
                format!("symbol {canonical_symbol} is blocked by denylist"),
            );
        }
        if !ctx.config.allowed_symbols.is_empty()
            && !symbol_matches_list(&canonical_symbol, &asset_class, &ctx.config.allowed_symbols)
        {
            record(
                "symbol_allowlist",
                false,
                format!("symbol {canonical_symbol} is not in canonical symbol allowlist"),
            );
        } else {
            record(
                "symbol_allowlist",
                true,
                format!("symbol {canonical_symbol} permitted"),
            );
        }
    }

    // 5b. Always-ON opposite-side wash-trade cross guard (fail-closed across ALL modes!)
    if let Some(conflict_reason) = check_opposite_side_wash_trade_conflict(
        order,
        &ctx.open_orders,
        ctx.exclude_order_id.as_deref(),
    ) {
        record("WASH_TRADE_OPPOSITE_ORDER_CONFLICT", false, conflict_reason);
    }

    // 5c. Configurable IRS 30-day wash-sale realized-loss advisory guideline (`warn` default |
    //     `info` | `off`; legacy `block` is preserved for wire compatibility and evaluated as
    //     advisory `warn` rather than rejecting orders).
    //     Applies ONLY to opening BUY / BUY_TO_OPEN orders; closing risk-reducing exits are ALWAYS allowed!
    if order.side == OrderSide::Buy
        && !risk_reducing
        && ctx.config.wash_sale_policy.surfaces_to_decision()
    {
        if let Some(cooldown) = ctx
            .wash_sale_cooldowns
            .iter()
            .find(|c| wash_sale_matches_order(&canonical_symbol, &asset_class, c))
        {
            match ctx.config.wash_sale_policy {
                WashSalePolicy::Block | WashSalePolicy::Warn => {
                    record(
                        "WASH_SALE_COOLDOWN_WARN",
                        true,
                        format!(
                            "guideline: opening BUY on {canonical_symbol} falls inside 30-day IRS wash-sale window (realized loss {} on {} closed {}; safe re-entry date: {}) — loss defers to cost basis; order allowed",
                            cooldown.realized_loss,
                            cooldown.symbol,
                            cooldown.loss_date_et,
                            cooldown.safe_reentry_date
                        ),
                    );
                }
                WashSalePolicy::Info | WashSalePolicy::Off => {}
            }
        }
    }

    // 6. Daily loss circuit breaker, peak-to-trough drawdown cap & daily order count (risk-increasing orders)
    if !risk_reducing {
        if ctx.config.environment.is_live()
            && (ctx.config.max_daily_loss.is_positive() || ctx.config.max_drawdown_pct.is_positive())
            && !ctx.account.last_equity.is_some_and(|v| v.is_positive())
        {
            record(
                "loss_baseline",
                false,
                "live loss controls require positive prior equity".to_string(),
            );
        }
        if ctx.config.max_daily_loss.is_negative() {
            record(
                "daily_loss_limit",
                false,
                format!(
                    "invalid negative max_daily_loss ({}) fails closed",
                    ctx.config.max_daily_loss
                ),
            );
        } else if let Ok(neg_limit) = ctx.config.max_daily_loss.checked_neg() {
            if ctx.daily_pnl <= neg_limit && ctx.config.max_daily_loss.is_positive() {
                record(
                    "daily_loss_limit",
                    false,
                    format!(
                        "daily PnL ({}) breached max daily loss limit (-{})",
                        ctx.daily_pnl, ctx.config.max_daily_loss
                    ),
                );
            } else {
                record(
                    "daily_loss_limit",
                    true,
                    format!("daily PnL ({}) within limit", ctx.daily_pnl),
                );
            }
        }
        if ctx.config.max_drawdown_pct.is_negative()
            || ctx.config.max_drawdown_pct > FixedDecimal::ONE
        {
            record(
                "max_drawdown_pct",
                false,
                format!(
                    "invalid max_drawdown_pct ({}) outside [0, 1] fails closed",
                    ctx.config.max_drawdown_pct
                ),
            );
        } else if ctx.config.max_drawdown_pct.is_positive() {
            if let Some(peak) = ctx.account.last_equity.filter(|e| e.is_positive()) {
                if peak > ctx.account.equity {
                    match peak
                        .checked_sub(ctx.account.equity)
                        .and_then(|dd| dd.checked_div(peak))
                    {
                        Ok(dd_pct) if dd_pct >= ctx.config.max_drawdown_pct => {
                            record(
                                "max_drawdown_pct",
                                false,
                                format!(
                                    "account drawdown ({dd_pct}) breached max_drawdown_pct ({})",
                                    ctx.config.max_drawdown_pct
                                ),
                            );
                        }
                        Ok(_) => {}
                        Err(_) => record(
                            "max_drawdown_pct",
                            false,
                            "account drawdown calculation overflow (fail-closed)".to_string(),
                        ),
                    }
                }
            }
        }
        if asset_class == AssetClass::UsEquity && !ctx.config.allow_equities {
            record(
                "equities_allowed",
                false,
                "US equities trading is disabled by user trading preferences".to_string(),
            );
        }
        if ctx.orders_submitted_today >= ctx.config.max_orders_per_day {
            record(
                "daily_order_count",
                false,
                format!(
                    "orders today ({}) reached max_orders_per_day ({})",
                    ctx.orders_submitted_today, ctx.config.max_orders_per_day
                ),
            );
        }
    }

    // 7. Asset tradability check (when asset metadata was fetched)
    if let Some(ref asset) = ctx.asset {
        if !asset.tradable {
            record(
                "asset_tradable",
                false,
                format!("asset {} is not tradable on broker", asset.symbol),
            );
        }
    }

    // 8. Quantity / Notional & Fractional rules
    let has_qty = order.qty.is_some();
    let has_notional = order.notional.is_some();
    if has_qty == has_notional {
        record(
            "qty_or_notional",
            false,
            "exactly one of qty or notional must be specified".to_string(),
        );
    }
    if let Some(qty) = order.qty {
        if !qty.is_positive() {
            record(
                "qty_positive",
                false,
                "qty must be strictly positive".to_string(),
            );
        } else if !qty.is_whole_integer() {
            if asset_class == AssetClass::UsOption {
                record(
                    "option_whole_contracts",
                    false,
                    "options orders must specify whole-number contract quantities".to_string(),
                );
            } else if !ctx.config.allow_fractional_shares {
                record(
                    "fractional_shares",
                    false,
                    "fractional share quantities are disabled by risk policy".to_string(),
                );
            } else if let Some(ref asset) = ctx.asset {
                if !asset.fractionable {
                    record(
                        "fractional_shares",
                        false,
                        format!("asset {} is not fractionable", asset.symbol),
                    );
                }
            }
        }
    }
    if let Some(notional) = order.notional {
        if !notional.is_positive() {
            record(
                "notional_positive",
                false,
                "notional must be strictly positive".to_string(),
            );
        } else if asset_class == AssetClass::UsOption {
            record(
                "option_no_notional",
                false,
                "notional dollar orders are unsupported for options".to_string(),
            );
        } else if !ctx.config.allow_fractional_shares {
            record(
                "fractional_notional",
                false,
                "notional (fractional) orders are disabled by risk policy".to_string(),
            );
        }
    }

    // Order type required price checks
    match order.order_type {
        OrderType::Limit => {
            if !order.limit_price.is_some_and(FixedDecimal::is_positive) {
                record(
                    "limit_price_required",
                    false,
                    "limit orders require a positive limit_price".to_string(),
                );
            }
        }
        OrderType::Stop => {
            if !order.stop_price.is_some_and(FixedDecimal::is_positive) {
                record(
                    "stop_price_required",
                    false,
                    "stop orders require a positive stop_price".to_string(),
                );
            }
        }
        OrderType::StopLimit => {
            if !order.limit_price.is_some_and(FixedDecimal::is_positive)
                || !order.stop_price.is_some_and(FixedDecimal::is_positive)
            {
                record(
                    "stop_limit_prices_required",
                    false,
                    "stop_limit orders require positive stop_price and limit_price".to_string(),
                );
            }
        }
        OrderType::Market => {}
        OrderType::TrailingStop => {
            let has_pct = order.trail_percent.is_some();
            let has_px = order.trail_price.is_some();
            if has_pct == has_px {
                record(
                    "trailing_stop_spec",
                    false,
                    "trailing_stop orders require exactly one of trail_percent or trail_price"
                        .to_string(),
                );
            } else if let Some(pct) = order.trail_percent {
                if !pct.is_positive() || pct > FixedDecimal::HUNDRED {
                    record(
                        "trailing_stop_spec",
                        false,
                        format!("trailing_stop trail_percent ({pct}) must be within (0, 100]"),
                    );
                }
            } else if let Some(px) = order.trail_price {
                if !px.is_positive() {
                    record(
                        "trailing_stop_spec",
                        false,
                        format!("trailing_stop trail_price ({px}) must be strictly positive"),
                    );
                }
            }
        }
    }

    // 8b. Cross-leg Bracket / OCO / OTO price geometry validation (non-bypassable common layer)
    let entry_ref_px = order
        .limit_price
        .or(order.stop_price)
        .or(ctx.reference_price)
        .or(order.reference_price);
    match order.order_class {
        OrderClass::Simple => {
            // Simple entries (e.g., options or non-bracket brokers) may carry gateway-managed
            // target exit plans (`take_profit` / `stop_loss`) that the gateway persists write-ahead
            // before stripping broker-unsupported bracket fields on the wire. Validate prices and
            // directional geometry deterministically here.
            if let Some(ref tp) = order.take_profit {
                if !tp.limit_price.is_positive() {
                    record(
                        "simple_exit_plan_positive",
                        false,
                        "simple exit plan take_profit.limit_price must be strictly positive"
                            .to_string(),
                    );
                } else if let Some(ref_px) = entry_ref_px {
                    if order.side == OrderSide::Buy && tp.limit_price <= ref_px {
                        record(
                            "simple_exit_plan_geometry",
                            false,
                            format!(
                                "long simple exit plan take_profit ({}) must exceed entry ({ref_px})",
                                tp.limit_price
                            ),
                        );
                    } else if order.side == OrderSide::Sell && tp.limit_price >= ref_px {
                        record(
                            "simple_exit_plan_geometry",
                            false,
                            format!(
                                "short simple exit plan take_profit ({}) must be below entry ({ref_px})",
                                tp.limit_price
                            ),
                        );
                    }
                }
            }
            if let Some(ref sl) = order.stop_loss {
                if !sl.stop_price.is_positive() {
                    record(
                        "simple_exit_plan_positive",
                        false,
                        "simple exit plan stop_loss.stop_price must be strictly positive"
                            .to_string(),
                    );
                } else {
                    if let Some(sl_lim) = sl.limit_price {
                        if !sl_lim.is_positive() {
                            record(
                                "simple_exit_plan_positive",
                                false,
                                "simple exit plan stop_loss.limit_price must be strictly positive"
                                    .to_string(),
                            );
                        } else if order.side == OrderSide::Buy && sl_lim > sl.stop_price {
                            record(
                                "simple_exit_plan_geometry",
                                false,
                                format!(
                                    "long simple exit plan stop_loss.limit_price ({sl_lim}) must be <= stop_price ({})",
                                    sl.stop_price
                                ),
                            );
                        } else if order.side == OrderSide::Sell && sl_lim < sl.stop_price {
                            record(
                                "simple_exit_plan_geometry",
                                false,
                                format!(
                                    "short simple exit plan stop_loss.limit_price ({sl_lim}) must be >= stop_price ({})",
                                    sl.stop_price
                                ),
                            );
                        }
                    }
                    if let Some(ref_px) = entry_ref_px {
                        if order.side == OrderSide::Buy && sl.stop_price >= ref_px {
                            record(
                                "simple_exit_plan_geometry",
                                false,
                                format!(
                                    "long simple exit plan stop_loss ({}) must be below entry ({ref_px})",
                                    sl.stop_price
                                ),
                            );
                        } else if order.side == OrderSide::Sell && sl.stop_price <= ref_px {
                            record(
                                "simple_exit_plan_geometry",
                                false,
                                format!(
                                    "short simple exit plan stop_loss ({}) must exceed entry ({ref_px})",
                                    sl.stop_price
                                ),
                            );
                        }
                    }
                }
            }
            if let (Some(ref tp), Some(ref sl)) = (&order.take_profit, &order.stop_loss) {
                if tp.limit_price.is_positive() && sl.stop_price.is_positive() {
                    if order.side == OrderSide::Buy && tp.limit_price <= sl.stop_price {
                        record(
                            "simple_exit_plan_geometry",
                            false,
                            format!(
                                "long simple exit plan take_profit ({}) must exceed stop_loss ({})",
                                tp.limit_price, sl.stop_price
                            ),
                        );
                    } else if order.side == OrderSide::Sell && tp.limit_price >= sl.stop_price {
                        record(
                            "simple_exit_plan_geometry",
                            false,
                            format!(
                                "short simple exit plan take_profit ({}) must be below stop_loss ({})",
                                tp.limit_price, sl.stop_price
                            ),
                        );
                    }
                }
            }
        }
        OrderClass::Bracket => match (&order.take_profit, &order.stop_loss) {
            (Some(tp), Some(sl)) => {
                if !tp.limit_price.is_positive() || !sl.stop_price.is_positive() {
                    record(
                        "bracket_legs_positive",
                        false,
                        "bracket orders require positive take_profit.limit_price and stop_loss.stop_price"
                            .to_string(),
                    );
                } else {
                    if let Some(sl_lim) = sl.limit_price {
                        if !sl_lim.is_positive() {
                            record(
                                "bracket_stop_limit_positive",
                                false,
                                "bracket stop_loss.limit_price must be positive".to_string(),
                            );
                        } else if order.side == OrderSide::Buy && sl_lim > sl.stop_price {
                            record(
                                "bracket_stop_limit_order",
                                false,
                                format!(
                                    "long bracket stop_loss.limit_price ({sl_lim}) must be <= stop_price ({})",
                                    sl.stop_price
                                ),
                            );
                        } else if order.side == OrderSide::Sell && sl_lim < sl.stop_price {
                            record(
                                "bracket_stop_limit_order",
                                false,
                                format!(
                                    "short bracket stop_loss.limit_price ({sl_lim}) must be >= stop_price ({})",
                                    sl.stop_price
                                ),
                            );
                        }
                    }
                    let max_stop_pct = FixedDecimal::from_str_exact("0.50").unwrap();
                    let max_tp_pct = FixedDecimal::from_str_exact("3.00").unwrap();
                    let min_rr = FixedDecimal::from_str_exact("0.50").unwrap();
                    let penny = FixedDecimal::from_str_exact("0.01").unwrap();
                    if order.side == OrderSide::Buy {
                        if tp.limit_price <= sl.stop_price {
                            record(
                                "bracket_leg_geometry",
                                false,
                                format!(
                                    "long bracket take_profit ({}) must exceed stop_loss ({})",
                                    tp.limit_price, sl.stop_price
                                ),
                            );
                        } else if let Some(ref_px) = entry_ref_px {
                            if tp.limit_price <= ref_px || sl.stop_price >= ref_px {
                                record(
                                    "bracket_leg_geometry",
                                    false,
                                    format!(
                                        "long bracket requires stop_loss ({}) < entry ({ref_px}) < take_profit ({})",
                                        sl.stop_price, tp.limit_price
                                    ),
                                );
                            } else {
                                let risk = ref_px
                                    .checked_sub(sl.stop_price)
                                    .unwrap_or(FixedDecimal::ZERO);
                                let reward = tp
                                    .limit_price
                                    .checked_sub(ref_px)
                                    .unwrap_or(FixedDecimal::ZERO);
                                if ref_px >= FixedDecimal::ONE && (risk < penny || reward < penny) {
                                    record(
                                        "bracket_min_tick_spacing",
                                        false,
                                        format!(
                                            "long bracket legs must sit at least $0.01 away from entry ({ref_px}): risk={risk}, reward={reward}"
                                        ),
                                    );
                                }
                                if let Ok(stop_pct) = risk.checked_div(ref_px) {
                                    if stop_pct > max_stop_pct {
                                        record(
                                            "bracket_stop_collar",
                                            false,
                                            format!(
                                                "long bracket stop_loss ({}) is {:.1}% below entry ({ref_px}), exceeding 50.0% protective stop collar",
                                                sl.stop_price,
                                                stop_pct.to_f64() * 100.0
                                            ),
                                        );
                                    }
                                }
                                if let Ok(tp_pct) = reward.checked_div(ref_px) {
                                    if tp_pct > max_tp_pct {
                                        record(
                                            "bracket_tp_collar",
                                            false,
                                            format!(
                                                "long bracket take_profit ({}) is {:.1}% above entry ({ref_px}), exceeding 300.0% target collar",
                                                tp.limit_price,
                                                tp_pct.to_f64() * 100.0
                                            ),
                                        );
                                    }
                                }
                                if risk.is_positive() {
                                    if let Ok(rr) = reward.checked_div(risk) {
                                        if rr < min_rr {
                                            record(
                                                "bracket_risk_reward",
                                                false,
                                                format!(
                                                    "long bracket reward-to-risk ratio ({rr}) is below minimum 0.50 (reward={reward}, risk={risk})"
                                                ),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        if tp.limit_price >= sl.stop_price {
                            record(
                                "bracket_leg_geometry",
                                false,
                                format!(
                                    "short bracket take_profit ({}) must be below stop_loss ({})",
                                    tp.limit_price, sl.stop_price
                                ),
                            );
                        } else if let Some(ref_px) = entry_ref_px {
                            if tp.limit_price >= ref_px || sl.stop_price <= ref_px {
                                record(
                                    "bracket_leg_geometry",
                                    false,
                                    format!(
                                        "short bracket requires take_profit ({}) < entry ({ref_px}) < stop_loss ({})",
                                        tp.limit_price, sl.stop_price
                                    ),
                                );
                            } else {
                                let risk = sl
                                    .stop_price
                                    .checked_sub(ref_px)
                                    .unwrap_or(FixedDecimal::ZERO);
                                let reward = ref_px
                                    .checked_sub(tp.limit_price)
                                    .unwrap_or(FixedDecimal::ZERO);
                                if ref_px >= FixedDecimal::ONE && (risk < penny || reward < penny) {
                                    record(
                                        "bracket_min_tick_spacing",
                                        false,
                                        format!(
                                            "short bracket legs must sit at least $0.01 away from entry ({ref_px}): risk={risk}, reward={reward}"
                                        ),
                                    );
                                }
                                if let Ok(stop_pct) = risk.checked_div(ref_px) {
                                    if stop_pct > max_stop_pct {
                                        record(
                                            "bracket_stop_collar",
                                            false,
                                            format!(
                                                "short bracket stop_loss ({}) is {:.1}% above entry ({ref_px}), exceeding 50.0% protective stop collar",
                                                sl.stop_price,
                                                stop_pct.to_f64() * 100.0
                                            ),
                                        );
                                    }
                                }
                                if risk.is_positive() {
                                    if let Ok(rr) = reward.checked_div(risk) {
                                        if rr < min_rr {
                                            record(
                                                "bracket_risk_reward",
                                                false,
                                                format!(
                                                    "short bracket reward-to-risk ratio ({rr}) is below minimum 0.50 (reward={reward}, risk={risk})"
                                                ),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => record(
                "bracket_legs_required",
                false,
                "bracket orders require both take_profit and stop_loss legs".to_string(),
            ),
        },
        OrderClass::Oco => match (&order.take_profit, &order.stop_loss) {
            (Some(tp), Some(sl)) => {
                if !tp.limit_price.is_positive() || !sl.stop_price.is_positive() {
                    record(
                        "oco_legs_positive",
                        false,
                        "OCO orders require positive take_profit and stop_loss prices".to_string(),
                    );
                } else {
                    if let Some(sl_lim) = sl.limit_price {
                        if !sl_lim.is_positive() {
                            record(
                                "oco_stop_limit_positive",
                                false,
                                "OCO stop_loss.limit_price must be positive".to_string(),
                            );
                        } else if order.side == OrderSide::Sell && sl_lim > sl.stop_price {
                            record(
                                "oco_stop_limit_order",
                                false,
                                format!(
                                    "sell OCO stop_loss.limit_price ({sl_lim}) must be <= stop_price ({})",
                                    sl.stop_price
                                ),
                            );
                        } else if order.side == OrderSide::Buy && sl_lim < sl.stop_price {
                            record(
                                "oco_stop_limit_order",
                                false,
                                format!(
                                    "buy-to-cover OCO stop_loss.limit_price ({sl_lim}) must be >= stop_price ({})",
                                    sl.stop_price
                                ),
                            );
                        }
                    }
                    if tp.limit_price == sl.stop_price {
                        record(
                            "oco_leg_geometry",
                            false,
                            "OCO take_profit and stop_loss prices must differ".to_string(),
                        );
                    } else if order.side == OrderSide::Sell && tp.limit_price <= sl.stop_price {
                        record(
                            "oco_leg_geometry",
                            false,
                            format!(
                                "sell OCO exit requires take_profit ({}) > stop_loss ({})",
                                tp.limit_price, sl.stop_price
                            ),
                        );
                    } else if order.side == OrderSide::Buy && tp.limit_price >= sl.stop_price {
                        record(
                            "oco_leg_geometry",
                            false,
                            format!(
                                "buy-to-cover OCO exit requires take_profit ({}) < stop_loss ({})",
                                tp.limit_price, sl.stop_price
                            ),
                        );
                    }
                }
            }
            _ => record(
                "oco_legs_required",
                false,
                "OCO orders require both take_profit and stop_loss legs".to_string(),
            ),
        },
        OrderClass::Oto => {
            if order.take_profit.is_none() && order.stop_loss.is_none() {
                record(
                    "oto_leg_required",
                    false,
                    "OTO orders require at least one take_profit or stop_loss leg".to_string(),
                );
            }
            if let Some(ref tp) = order.take_profit {
                if !tp.limit_price.is_positive() {
                    record(
                        "oto_legs_positive",
                        false,
                        "OTO take_profit.limit_price must be strictly positive".to_string(),
                    );
                } else if let Some(ref_px) = entry_ref_px {
                    if order.side == OrderSide::Buy && tp.limit_price <= ref_px {
                        record(
                            "oto_leg_geometry",
                            false,
                            format!(
                                "long OTO take_profit ({}) must exceed entry ({ref_px})",
                                tp.limit_price
                            ),
                        );
                    } else if order.side == OrderSide::Sell && tp.limit_price >= ref_px {
                        record(
                            "oto_leg_geometry",
                            false,
                            format!(
                                "short OTO take_profit ({}) must be below entry ({ref_px})",
                                tp.limit_price
                            ),
                        );
                    }
                }
            }
            if let Some(ref sl) = order.stop_loss {
                if !sl.stop_price.is_positive() {
                    record(
                        "oto_legs_positive",
                        false,
                        "OTO stop_loss.stop_price must be strictly positive".to_string(),
                    );
                } else {
                    if let Some(sl_lim) = sl.limit_price {
                        if !sl_lim.is_positive() {
                            record(
                                "oto_stop_limit_positive",
                                false,
                                "OTO stop_loss.limit_price must be positive".to_string(),
                            );
                        } else if order.side == OrderSide::Buy && sl_lim > sl.stop_price {
                            record(
                                "oto_stop_limit_order",
                                false,
                                format!(
                                    "long OTO stop_loss.limit_price ({sl_lim}) must be <= stop_price ({})",
                                    sl.stop_price
                                ),
                            );
                        } else if order.side == OrderSide::Sell && sl_lim < sl.stop_price {
                            record(
                                "oto_stop_limit_order",
                                false,
                                format!(
                                    "short OTO stop_loss.limit_price ({sl_lim}) must be >= stop_price ({})",
                                    sl.stop_price
                                ),
                            );
                        }
                    }
                    if let Some(ref_px) = entry_ref_px {
                        if order.side == OrderSide::Buy && sl.stop_price >= ref_px {
                            record(
                                "oto_leg_geometry",
                                false,
                                format!(
                                    "long OTO stop_loss ({}) must be below entry ({ref_px})",
                                    sl.stop_price
                                ),
                            );
                        } else if order.side == OrderSide::Sell && sl.stop_price <= ref_px {
                            record(
                                "oto_leg_geometry",
                                false,
                                format!(
                                    "short OTO stop_loss ({}) must exceed entry ({ref_px})",
                                    sl.stop_price
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    // 8c. Mandatory broker-native bracket protection on opening equity entries (fail-closed default)
    if asset_class == AssetClass::UsOption && order.order_class != OrderClass::Simple {
        record(
            "option_bracket_unsupported",
            false,
            format!(
                "options orders do not support order_class={} (use order_class=simple; long options are defined-risk with contract expiration)",
                order.order_class.as_str()
            ),
        );
    }
    if ctx.config.require_bracket_on_entry && !risk_reducing && asset_class == AssetClass::UsEquity
    {
        let mut bracket_ok = true;
        if order.order_class != OrderClass::Bracket {
            bracket_ok = false;
            record(
                "require_bracket_on_entry",
                false,
                "opening US equity orders require atomic broker-native bracket protection (order_class=bracket with take_profit, stop_loss, and time_in_force=gtc) so positions self-exit even if the agent disconnects".to_string(),
            );
        }
        if order.time_in_force != TimeInForce::Gtc {
            bracket_ok = false;
            record(
                "bracket_tif_gtc",
                false,
                format!(
                    "mandatory bracket opening equity orders require time_in_force=gtc (got {}) so broker-side TP/SL legs persist across sessions",
                    order.time_in_force.as_str()
                ),
            );
        }
        if order.extended_hours {
            bracket_ok = false;
            record(
                "bracket_no_extended_hours",
                false,
                "opening equity orders cannot use extended_hours=true while require_bracket_on_entry is enabled (brokers reject native brackets in extended hours; closing orders remain allowed)".to_string(),
            );
        }
        if order.notional.is_some()
            || !order
                .qty
                .is_some_and(|q| q.is_positive() && q.is_whole_integer())
        {
            bracket_ok = false;
            record(
                "bracket_whole_shares",
                false,
                "mandatory bracket opening equity orders require whole-share integer qty >= 1 (no fractional shares or notional dollar orders)".to_string(),
            );
        }
        if entry_ref_px.is_none() {
            bracket_ok = false;
            record(
                "bracket_reference_price_required",
                false,
                "opening bracket order requires limit_price, stop_price, or reference_price to verify TP/SL geometry and risk collars".to_string(),
            );
        }
        if bracket_ok && order.take_profit.is_some() && order.stop_loss.is_some() {
            record(
                "require_bracket_on_entry",
                true,
                "opening equity order carries atomic broker-native GTC bracket protection"
                    .to_string(),
            );
        }
    }

    // 9. Extended-hours & session-aware US market-hours (23/5 & 24/5) rules
    if let Some(ref clock) = ctx.market_clock {
        let phase = clock.session_phase.trim().to_ascii_lowercase();
        match phase.as_str() {
            "regular" => {
                record(
                    "market_hours",
                    true,
                    "regular trading hours active".to_string(),
                );
                if order.extended_hours {
                    if !ctx.config.allow_extended_hours {
                        record(
                            "extended_hours",
                            false,
                            "extended-hours trading is disabled by risk policy".to_string(),
                        );
                    } else {
                        let mut ext_ok = true;
                        if asset_class != AssetClass::UsEquity {
                            ext_ok = false;
                            record(
                                "extended_hours_equity_only",
                                false,
                                "extended-hours orders are permitted only for US equities"
                                    .to_string(),
                            );
                        }
                        if order.order_class != OrderClass::Simple {
                            ext_ok = false;
                            record(
                                "extended_hours_simple_only",
                                false,
                                format!(
                                    "extended-hours orders require order_class=simple (got {})",
                                    order.order_class.as_str()
                                ),
                            );
                        }
                        if order.order_type != OrderType::Limit {
                            ext_ok = false;
                            record(
                                "extended_hours_limit_only",
                                false,
                                "extended-hours orders MUST use order_type=limit".to_string(),
                            );
                        }
                        if order.time_in_force != TimeInForce::Day {
                            ext_ok = false;
                            record(
                                "extended_hours_day_only",
                                false,
                                "extended-hours orders MUST use time_in_force=day".to_string(),
                            );
                        }
                        match order.qty {
                            Some(q) if q.is_positive() && q.is_whole_integer() => {}
                            _ => {
                                ext_ok = false;
                                record(
                                    "extended_hours_whole_shares",
                                    false,
                                    "extended-hours orders MUST specify whole-share integer qty (no fractional/notional)"
                                        .to_string(),
                                );
                            }
                        }
                        if ext_ok {
                            record(
                                "extended_hours",
                                true,
                                "extended-hours whole-share LIMIT+DAY rules satisfied".to_string(),
                            );
                        }
                    }
                }
            }
            "overnight" | "pre_market" | "after_hours" => {
                let is_overnight = phase == "overnight";
                let mut session_ok = true;

                if asset_class == AssetClass::UsOption {
                    session_ok = false;
                    record(
                        "options_regular_hours_only",
                        false,
                        format!(
                            "options orders are only permitted during regular trading hours (current session: {phase})"
                        ),
                    );
                } else if asset_class != AssetClass::UsEquity {
                    session_ok = false;
                    record(
                        "extended_hours_equity_only",
                        false,
                        format!("{phase} session orders are permitted only for US equities"),
                    );
                } else if ctx.exclude_order_id.is_some() && risk_reducing && !order.extended_hours {
                    // Replacing an existing resting RTH-queued risk-reducing closing exit order
                    // (e.g., GTC take-profit/stop-limit/OCO leg) in place preserves its RTH-only
                    // session eligibility (`PATCH /v2/orders/{id}` cannot toggle `extended_hours`).
                    record(
                        "market_hours",
                        true,
                        format!(
                            "allowing in-place replacement of resting RTH closing exit order during {phase}"
                        ),
                    );
                    session_ok = false;
                } else if risk_reducing
                    && !order.extended_hours
                    && ((order.order_class == OrderClass::Oco
                        && order.order_type == OrderType::Limit
                        && matches!(order.time_in_force, TimeInForce::Day | TimeInForce::Gtc))
                        || (order.order_class == OrderClass::Simple
                            && (matches!(
                                order.order_type,
                                OrderType::Stop | OrderType::StopLimit | OrderType::TrailingStop
                            ) || (order.order_type == OrderType::Limit
                                && order.time_in_force == TimeInForce::Gtc))))
                {
                    // Strictly risk-reducing RTH-queued protective exit orders (atomic GTC/DAY OCO
                    // take-profit + stop-loss, protective stops, or GTC RTH closing limits) cannot
                    // set `extended_hours=true` on Alpaca and queue cleanly for regular market hours,
                    // matching the `closed`/`maintenance_break` risk-reducing close rule while still
                    // rejecting accidental DAY Simple Limit/Market closes missing `extended_hours=true`.
                    record(
                        "market_hours",
                        true,
                        format!(
                            "allowing strictly risk-reducing RTH-queued protective exit order during {phase}"
                        ),
                    );
                    session_ok = false;
                } else if !ctx.config.allow_extended_hours {
                    session_ok = false;
                    record(
                        "extended_hours",
                        false,
                        format!(
                            "extended-hours trading is disabled by risk policy (current session: {phase})"
                        ),
                    );
                } else {
                    if !order.extended_hours {
                        session_ok = false;
                        record(
                            "extended_hours_required",
                            false,
                            format!(
                                "orders submitted during {phase} session MUST set extended_hours=true"
                            ),
                        );
                    }
                    if order.order_class != OrderClass::Simple {
                        session_ok = false;
                        record(
                            "extended_hours_simple_only",
                            false,
                            format!(
                                "{phase} orders require order_class=simple (got {})",
                                order.order_class.as_str()
                            ),
                        );
                    }
                    if order.order_type != OrderType::Limit {
                        session_ok = false;
                        record(
                            "extended_hours_limit_only",
                            false,
                            format!("{phase} orders MUST use order_type=limit"),
                        );
                    }
                    if order.time_in_force != TimeInForce::Day {
                        session_ok = false;
                        record(
                            "extended_hours_day_only",
                            false,
                            format!("{phase} orders MUST use time_in_force=day"),
                        );
                    }
                    match order.qty {
                        Some(q)
                            if q.is_positive()
                                && q.is_whole_integer()
                                && order.notional.is_none() => {}
                        _ => {
                            session_ok = false;
                            record(
                                "extended_hours_whole_shares",
                                false,
                                format!(
                                    "{phase} orders MUST specify whole-share integer qty (no fractional/notional)"
                                ),
                            );
                        }
                    }
                    if is_overnight {
                        if let Some(ref asset) = ctx.asset {
                            if !asset.overnight_tradable {
                                session_ok = false;
                                record(
                                    "overnight_not_tradable",
                                    false,
                                    format!(
                                        "asset {} is not tradable during US overnight session",
                                        asset.symbol
                                    ),
                                );
                            }
                        }
                    }
                }

                if session_ok {
                    record(
                        "market_hours",
                        true,
                        format!("{phase} whole-share LIMIT+DAY equity rules satisfied"),
                    );
                }
            }
            _ => {
                // "maintenance_break", "closed", or any unknown non-open phase (fail-closed)
                if asset_class == AssetClass::UsOption {
                    record(
                        "options_regular_hours_only",
                        false,
                        format!(
                            "options orders are only permitted during regular trading hours (current session: {phase})"
                        ),
                    );
                } else if !risk_reducing {
                    record(
                        "market_closed",
                        false,
                        format!(
                            "US market is closed for opening orders (session_phase={phase}, next_open_utc={})",
                            clock.next_open_utc
                        ),
                    );
                } else {
                    record(
                        "market_closed",
                        true,
                        format!(
                            "US market is in {phase}; allowing strictly risk-reducing closing order"
                        ),
                    );
                }
                if order.extended_hours {
                    if !ctx.config.allow_extended_hours {
                        record(
                            "extended_hours",
                            false,
                            "extended-hours trading is disabled by risk policy".to_string(),
                        );
                    } else {
                        if asset_class != AssetClass::UsEquity {
                            record(
                                "extended_hours_equity_only",
                                false,
                                "extended-hours orders are permitted only for US equities"
                                    .to_string(),
                            );
                        }
                        if order.order_class != OrderClass::Simple {
                            record(
                                "extended_hours_simple_only",
                                false,
                                format!(
                                    "extended-hours orders require order_class=simple (got {})",
                                    order.order_class.as_str()
                                ),
                            );
                        }
                        if order.order_type != OrderType::Limit {
                            record(
                                "extended_hours_limit_only",
                                false,
                                "extended-hours orders MUST use order_type=limit".to_string(),
                            );
                        }
                        if order.time_in_force != TimeInForce::Day {
                            record(
                                "extended_hours_day_only",
                                false,
                                "extended-hours orders MUST use time_in_force=day".to_string(),
                            );
                        }
                        if !order
                            .qty
                            .is_some_and(|q| q.is_positive() && q.is_whole_integer())
                            || order.notional.is_some()
                        {
                            record(
                                "extended_hours_whole_shares",
                                false,
                                "extended-hours orders MUST specify whole-share integer qty (no fractional/notional)"
                                    .to_string(),
                            );
                        }
                    }
                }
            }
        }
    } else if order.extended_hours {
        if !ctx.config.allow_extended_hours {
            record(
                "extended_hours",
                false,
                "extended-hours trading is disabled by risk policy".to_string(),
            );
        } else {
            let mut ext_ok = true;
            if asset_class != AssetClass::UsEquity {
                ext_ok = false;
                record(
                    "extended_hours_equity_only",
                    false,
                    "extended-hours orders are permitted only for US equities".to_string(),
                );
            }
            if order.order_class != OrderClass::Simple {
                ext_ok = false;
                record(
                    "extended_hours_simple_only",
                    false,
                    format!(
                        "extended-hours orders require order_class=simple (got {})",
                        order.order_class.as_str()
                    ),
                );
            }
            if order.order_type != OrderType::Limit {
                ext_ok = false;
                record(
                    "extended_hours_limit_only",
                    false,
                    "extended-hours orders MUST use order_type=limit".to_string(),
                );
            }
            if order.time_in_force != TimeInForce::Day {
                ext_ok = false;
                record(
                    "extended_hours_day_only",
                    false,
                    "extended-hours orders MUST use time_in_force=day".to_string(),
                );
            }
            match order.qty {
                Some(q) if q.is_positive() && q.is_whole_integer() && order.notional.is_none() => {}
                _ => {
                    ext_ok = false;
                    record(
                        "extended_hours_whole_shares",
                        false,
                        "extended-hours orders MUST specify whole-share integer qty (no fractional/notional)"
                            .to_string(),
                    );
                }
            }
            if ext_ok {
                record(
                    "extended_hours",
                    true,
                    "extended-hours whole-share LIMIT+DAY rules satisfied".to_string(),
                );
            }
        }
    }

    // Compute estimated order notional (exact fixed-point 10^-9)
    let est_unit_price = order
        .limit_price
        .or(order.stop_price)
        .or(ctx.reference_price)
        .or(order.reference_price);
    let multiplier = if asset_class == AssetClass::UsOption {
        FixedDecimal::HUNDRED
    } else {
        FixedDecimal::ONE
    };
    let est_notional: Option<FixedDecimal> = if let Some(n) = order.notional {
        Some(n)
    } else if let (Some(q), Some(p)) = (order.qty, est_unit_price) {
        q.checked_mul(p)
            .and_then(|v| v.checked_mul(multiplier))
            .ok()
    } else {
        None
    };

    // 10. Max order notional, buying power, and single-position concentration
    if !risk_reducing {
        match est_notional {
            Some(notional) => {
                if notional > ctx.config.max_order_notional {
                    record(
                        "max_order_notional",
                        false,
                        format!(
                            "order notional (${notional}) exceeds max_order_notional (${})",
                            ctx.config.max_order_notional
                        ),
                    );
                } else {
                    record(
                        "max_order_notional",
                        true,
                        format!("order notional (${notional}) within limit"),
                    );
                }

                if order.side == OrderSide::Buy && notional > ctx.account.buying_power {
                    record(
                        "buying_power",
                        false,
                        format!(
                            "order notional (${notional}) exceeds buying power (${})",
                            ctx.account.buying_power
                        ),
                    );
                }
            }
            None => {
                record(
                    "notional_price_required",
                    false,
                    "unable to determine order notional: supply limit_price, stop_price, or reference_price for pre-trade risk check"
                        .to_string(),
                );
            }
        }
    }

    // 11. Closing over-sell/over-buy, short-flip prevention & equity covered-call encumbrance
    let effective_equity_qty = order.qty.or_else(|| {
        if let (Some(n), Some(p)) = (order.notional, est_unit_price) {
            if p.is_positive() {
                return n.checked_div(p).ok();
            }
        }
        None
    });
    if asset_class == AssetClass::UsEquity && order.side == OrderSide::Sell {
        let held_shares = existing_equity_qty_for_symbol(&ctx.positions, &canonical_symbol);
        let avail_shares = available_position_qty_after_open_closes(
            held_shares,
            &ctx.open_orders,
            ctx.exclude_order_id.as_deref(),
            &AssetClass::UsEquity,
            &canonical_symbol,
            OrderSide::Sell,
        );
        let sell_qty = effective_equity_qty;

        if let Some(qty) = sell_qty {
            let is_explicit_close =
                matches!(order.position_intent, Some(PositionIntent::SellToClose));
            let is_explicit_short =
                matches!(order.position_intent, Some(PositionIntent::SellToOpen));

            if is_explicit_close && (!avail_shares.is_positive() || qty > avail_shares) {
                record(
                    "closing_oversell_prevention",
                    false,
                    format!(
                        "sell_to_close qty ({qty}) exceeds unreserved long {canonical_symbol} position ({avail_shares} available of {held_shares} held)"
                    ),
                );
            } else if held_shares.is_positive() && qty > avail_shares && !is_explicit_short {
                record(
                    "short_flip_prevention",
                    false,
                    format!(
                        "sell qty ({qty}) exceeds unreserved long {canonical_symbol} position ({avail_shares} available of {held_shares} held) and would flip short"
                    ),
                );
            } else if (!held_shares.is_positive() || qty > avail_shares)
                && (!ctx.config.allow_short_equity || !ctx.account.shorting_enabled)
            {
                record(
                    "short_equity_disabled",
                    false,
                    format!(
                        "short selling {canonical_symbol} is disabled (policy={}, account_shorting={})",
                        ctx.config.allow_short_equity, ctx.account.shorting_enabled
                    ),
                );
            } else if (!held_shares.is_positive() || qty > avail_shares)
                && ctx.asset.as_ref().is_some_and(|a| !a.shortable)
            {
                record(
                    "asset_shortable",
                    false,
                    format!("asset {canonical_symbol} is not shortable"),
                );
            } else {
                record(
                    "closing_oversell_prevention",
                    true,
                    format!("sell qty ({qty}) verified against position ({avail_shares} available of {held_shares} held)"),
                );
            }

            // Covered-call share encumbrance guard when selling underlying equity shares!
            if held_shares.is_positive() {
                let encumbered = encumbered_short_call_shares(
                    &ctx.positions,
                    &ctx.open_orders,
                    ctx.exclude_order_id.as_deref(),
                    &canonical_symbol,
                );
                if encumbered.is_positive() {
                    let remaining = avail_shares.checked_sub(qty).unwrap_or(FixedDecimal::ZERO);
                    if remaining < encumbered {
                        record(
                            "covered_call_share_encumbrance",
                            false,
                            format!(
                                "selling {qty} shares of {canonical_symbol} leaves {remaining} shares, below {encumbered} shares encumbered by open short calls"
                            ),
                        );
                    }
                }
            }
        } else {
            // Fail-closed: notional-based equity SELL orders MUST supply a positive price so the
            // policy engine can verify held shares, short-flip prevention, and covered-call encumbrance.
            record(
                "sell_notional_price_required",
                false,
                format!(
                    "notional sell order on {canonical_symbol} requires limit_price, stop_price, or reference_price to verify held/unencumbered share quantity"
                ),
            );
        }
    } else if asset_class == AssetClass::UsEquity
        && order.side == OrderSide::Buy
        && matches!(order.position_intent, Some(PositionIntent::BuyToClose))
    {
        let existing_shares = existing_equity_qty_for_symbol(&ctx.positions, &canonical_symbol);
        if let Some(qty) = effective_equity_qty {
            let short_abs = available_position_qty_after_open_closes(
                existing_shares,
                &ctx.open_orders,
                ctx.exclude_order_id.as_deref(),
                &AssetClass::UsEquity,
                &canonical_symbol,
                OrderSide::Buy,
            );
            if !existing_shares.is_negative() || !short_abs.is_positive() || qty > short_abs {
                record(
                    "equity_closing_overbuy",
                    false,
                    format!(
                        "buy_to_close qty ({qty}) exceeds unreserved short {canonical_symbol} position ({short_abs})"
                    ),
                );
            } else {
                record(
                    "equity_closing_overbuy",
                    true,
                    format!(
                        "buy_to_close qty ({qty}) verified against short {canonical_symbol} position ({short_abs})"
                    ),
                );
            }
        } else {
            record(
                "equity_closing_overbuy_notional_price_required",
                false,
                format!(
                    "notional buy_to_close order on {canonical_symbol} requires limit_price, stop_price, or reference_price to verify existing short share quantity"
                ),
            );
        }
    }

    let mut effective_risk_notional = est_notional;
    let mut order_is_covered_call = false;

    // 12. Options trading, short-option collateral exposure & covered-call share encumbrance
    if asset_class == AssetClass::UsOption {
        if !ctx.config.allow_options {
            record(
                "options_allowed",
                false,
                "options trading is disabled by risk policy".to_string(),
            );
        } else {
            match parse_occ_option_symbol(&canonical_symbol) {
                Err(e) => record("occ_option_symbol", false, e.to_string()),
                Ok(parsed) => {
                    let qty = order.qty.unwrap_or(FixedDecimal::ZERO);
                    let existing_opt =
                        existing_option_qty_for_contract(&ctx.positions, &parsed.occ_symbol);
                    let avail_long_opt = available_position_qty_after_open_closes(
                        existing_opt,
                        &ctx.open_orders,
                        ctx.exclude_order_id.as_deref(),
                        &AssetClass::UsOption,
                        &parsed.occ_symbol,
                        OrderSide::Sell,
                    );
                    let avail_short_opt_abs = available_position_qty_after_open_closes(
                        existing_opt,
                        &ctx.open_orders,
                        ctx.exclude_order_id.as_deref(),
                        &AssetClass::UsOption,
                        &parsed.occ_symbol,
                        OrderSide::Buy,
                    );
                    let is_closing_long_opt = order.side == OrderSide::Sell
                        && (matches!(order.position_intent, Some(PositionIntent::SellToClose))
                            || (order.position_intent.is_none()
                                && avail_long_opt.is_positive()
                                && qty <= avail_long_opt));
                    let is_closing_short_opt = order.side == OrderSide::Buy
                        && (matches!(order.position_intent, Some(PositionIntent::BuyToClose))
                            || (order.position_intent.is_none()
                                && avail_short_opt_abs.is_positive()
                                && qty <= avail_short_opt_abs));

                    if order.side == OrderSide::Buy
                        && !is_closing_short_opt
                        && ctx.account.options_trading_level < 2
                    {
                        record(
                            "options_trading_level",
                            false,
                            format!(
                                "opening buy option order requires options_trading_level >= 2 (account level={})",
                                ctx.account.options_trading_level
                            ),
                        );
                    }

                    if order.side == OrderSide::Buy
                        && matches!(order.position_intent, Some(PositionIntent::BuyToClose))
                        && (!avail_short_opt_abs.is_positive() || qty > avail_short_opt_abs)
                    {
                        record(
                            "option_closing_overbuy",
                            false,
                            format!(
                                "buy_to_close option qty ({qty}) exceeds unreserved short position ({avail_short_opt_abs} available of {existing_opt})"
                            ),
                        );
                    } else if order.side == OrderSide::Sell
                        && matches!(order.position_intent, Some(PositionIntent::SellToClose))
                        && (!avail_long_opt.is_positive() || qty > avail_long_opt)
                    {
                        record(
                            "option_closing_oversell",
                            false,
                            format!(
                                "sell_to_close option qty ({qty}) exceeds unreserved long position ({avail_long_opt} available of {existing_opt})"
                            ),
                        );
                    } else if order.side == OrderSide::Sell && !is_closing_long_opt {
                        // Opening (or adding to) a short option position!
                        if parsed.option_type == "PUT" {
                            // Cash-secured put collateral = strike * 100 * contracts
                            let collateral = parsed
                                .strike
                                .checked_mul(FixedDecimal::HUNDRED)
                                .and_then(|v| v.checked_mul(qty));
                            match collateral {
                                Ok(req_collateral) => {
                                    effective_risk_notional = Some(
                                        effective_risk_notional
                                            .map_or(req_collateral, |n| n.max_val(req_collateral)),
                                    );
                                    let bp = ctx
                                        .account
                                        .non_marginable_buying_power
                                        .unwrap_or(ctx.account.buying_power);
                                    if req_collateral > bp {
                                        record(
                                            "short_put_collateral",
                                            false,
                                            format!(
                                                "short put cash-secured collateral (${req_collateral}) exceeds buying power (${bp})"
                                            ),
                                        );
                                    } else if req_collateral > ctx.config.max_order_notional {
                                        record(
                                            "short_put_collateral",
                                            false,
                                            format!(
                                                "short put collateral (${req_collateral}) exceeds max_order_notional (${})",
                                                ctx.config.max_order_notional
                                            ),
                                        );
                                    } else {
                                        record(
                                            "short_put_collateral",
                                            true,
                                            format!(
                                                "short put collateral (${req_collateral}) covered by buying power (${bp})"
                                            ),
                                        );
                                    }
                                }
                                Err(_) => record(
                                    "short_put_collateral",
                                    false,
                                    "short put collateral overflow".to_string(),
                                ),
                            }
                        } else {
                            // Short CALL -> verify covered-call share encumbrance!
                            let mut total_underlying_shares = FixedDecimal::ZERO;
                            for pos in &ctx.positions {
                                if pos.asset_class == AssetClass::UsEquity
                                    && pos.qty.is_positive()
                                    && option_root_matches_equity(&parsed.occ_symbol, &pos.symbol)
                                {
                                    total_underlying_shares =
                                        total_underlying_shares.saturating_add(pos.qty);
                                }
                            }
                            let already_encumbered = encumbered_short_call_shares(
                                &ctx.positions,
                                &ctx.open_orders,
                                ctx.exclude_order_id.as_deref(),
                                &parsed.occ_symbol,
                            );
                            let free_shares = total_underlying_shares
                                .checked_sub(already_encumbered)
                                .unwrap_or(FixedDecimal::ZERO)
                                .max_val(FixedDecimal::ZERO);
                            let required_shares = qty
                                .checked_mul(FixedDecimal::HUNDRED)
                                .unwrap_or(FixedDecimal::from_scaled_nanos(i128::MAX));

                            if free_shares >= required_shares {
                                order_is_covered_call = true;
                                record(
                                    "covered_call_share_encumbrance",
                                    true,
                                    format!(
                                        "short call covered: {free_shares} unencumbered shares >= {required_shares} required"
                                    ),
                                );
                            } else if ctx.config.allow_naked_short_calls
                                && ctx.account.options_trading_level >= 3
                            {
                                let uncovered_shares = required_shares
                                    .checked_sub(free_shares)
                                    .unwrap_or(required_shares)
                                    .max_val(FixedDecimal::ZERO);
                                match parsed.strike.checked_mul(uncovered_shares) {
                                    Ok(call_col) => {
                                        effective_risk_notional = Some(
                                            effective_risk_notional
                                                .map_or(call_col, |n| n.max_val(call_col)),
                                        );
                                        record(
                                            "covered_call_share_encumbrance",
                                            true,
                                            "naked short call explicitly permitted by policy and options level >= 3"
                                                .to_string(),
                                        );
                                    }
                                    Err(_) => record(
                                        "covered_call_share_encumbrance",
                                        false,
                                        "naked short call collateral overflow".to_string(),
                                    ),
                                }
                            } else {
                                record(
                                    "covered_call_share_encumbrance",
                                    false,
                                    format!(
                                        "uncovered short call rejected: need {required_shares} shares of {}, only {free_shares} unencumbered ({total_underlying_shares} held - {already_encumbered} encumbered)",
                                        parsed.underlying
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // Single-position concentration per underlying root (equity + option root exposure +
    // sibling-deduped pending opening orders, plus uncovered short-option collateral;
    // covered calls are excluded).
    if !risk_reducing {
        if let Some(order_exposure) = effective_risk_notional {
            if ctx.config.max_single_position_pct.is_negative()
                || ctx.config.max_single_position_pct > FixedDecimal::ONE
            {
                record(
                    "max_single_position_pct",
                    false,
                    format!(
                        "invalid max_single_position_pct ({}) outside [0, 1] fails closed",
                        ctx.config.max_single_position_pct
                    ),
                );
            } else if ctx.config.max_single_position_pct.is_positive()
                && !(asset_class == AssetClass::UsOption && order_is_covered_call)
                && (order.side == OrderSide::Buy
                    || asset_class == AssetClass::UsEquity
                    || asset_class == AssetClass::UsOption)
            {
                if !ctx.account.equity.is_positive() {
                    record(
                        "max_single_position_pct",
                        false,
                        format!(
                            "account equity ({}) must be positive to evaluate position concentration",
                            ctx.account.equity
                        ),
                    );
                } else {
                    match existing_exposure_for_underlying_root(
                        &ctx.positions,
                        &ctx.open_orders,
                        ctx.exclude_order_id.as_deref(),
                        &asset_class,
                        &canonical_symbol,
                    )
                    .and_then(|existing_mv| {
                        existing_mv
                            .checked_add(order_exposure)
                            .and_then(|mv| mv.checked_div(ctx.account.equity))
                            .map_err(|_| {
                                "position concentration calculation overflow (fail-closed)"
                                    .to_string()
                            })
                    }) {
                        Ok(pct) if pct > ctx.config.max_single_position_pct => {
                            record(
                                "max_single_position_pct",
                                false,
                                format!(
                                    "projected position concentration ({pct}) exceeds max_single_position_pct ({})",
                                    ctx.config.max_single_position_pct
                                ),
                            );
                        }
                        Ok(pct) => record(
                            "max_single_position_pct",
                            true,
                            format!("projected concentration ({pct}) within cap"),
                        ),
                        Err(err_msg) => {
                            record("max_single_position_pct", false, err_msg);
                        }
                    }
                }
            }
        }
    }

    if let Some(cap) = ctx.config.target_invested_cap_usd {
        if cap.is_negative() {
            record(
                "target_invested_cap_usd",
                false,
                format!("target_invested_cap_usd (${cap}) must be non-negative"),
            );
        } else if !risk_reducing {
            match compute_current_invested_usd(
                &ctx.positions,
                &ctx.open_orders,
                ctx.exclude_order_id.as_deref(),
            ) {
                Err(err_msg) => record("target_invested_cap_usd", false, err_msg),
                Ok(current_invested) => {
                    let cap_order_exposure = if order_is_covered_call {
                        Some(FixedDecimal::ZERO)
                    } else {
                        effective_risk_notional
                    };
                    match cap_order_exposure {
                        Some(add_exp) => match current_invested.checked_add(add_exp) {
                            Ok(projected) if projected <= cap => record(
                                "target_invested_cap_usd",
                                true,
                                format!(
                                    "projected invested capital (${projected}) within target_invested_cap_usd (${cap})"
                                ),
                            ),
                            Ok(projected) => record(
                                "target_invested_cap_usd",
                                false,
                                format!(
                                    "projected invested capital (${projected} = current ${current_invested} + order ${add_exp}) exceeds target_invested_cap_usd (${cap})"
                                ),
                            ),
                            Err(_) => record(
                                "target_invested_cap_usd",
                                false,
                                "projected invested capital overflow".to_string(),
                            ),
                        },
                        None => record(
                            "target_invested_cap_usd",
                            false,
                            "unable to determine order exposure for target_invested_cap_usd check"
                                .to_string(),
                        ),
                    }
                }
            }
        }
    }

    // 9. Canonical omni-policy AWS Cedar trading baseline guard (fail-closed, non-overridable).
    let cedar_outcome = crate::cedar_guard::evaluate_cedar_pre_trade(
        order,
        ctx,
        &canonical_symbol,
        &asset_class,
        effective_risk_notional,
        risk_reducing,
    );
    if let Some(ref reason) = cedar_outcome.denial_reason {
        record("omni_policy_cedar", false, reason.clone());
    } else {
        record(
            "omni_policy_cedar",
            true,
            format!("bundle={} verified", cedar_outcome.bundle_hash),
        );
    }

    let (requires_approval, approval_reason) = if !rejections.is_empty() || risk_reducing {
        (false, None)
    } else if ctx.config.require_approval {
        (
            true,
            Some(
                "user trading preferences enforce Stage B approval for all opening orders"
                    .to_string(),
            ),
        )
    } else if let (Some(thresh), Some(notional)) =
        (ctx.config.approval_threshold_usd, effective_risk_notional)
    {
        if notional >= thresh {
            (
                true,
                Some(format!(
                    "order risk notional (${notional}) meets/exceeds approval_threshold_usd (${thresh})"
                )),
            )
        } else if cedar_outcome.requires_approval {
            (true, cedar_outcome.approval_reason)
        } else {
            (false, None)
        }
    } else if cedar_outcome.requires_approval {
        (true, cedar_outcome.approval_reason)
    } else {
        (false, None)
    };

    PolicyDecision {
        allowed: rejections.is_empty(),
        canonical_symbol,
        estimated_notional: effective_risk_notional,
        requires_approval,
        approval_reason,
        verdicts,
        rejection_reasons: rejections,
    }
}

fn hydrate_bracket_legs_for_replace(
    existing: &Order,
    open_orders: &[Order],
) -> (OrderClass, Option<TakeProfitSpec>, Option<StopLossSpec>) {
    if existing.order_class != OrderClass::Bracket {
        return (OrderClass::Simple, None, None);
    }

    let existing_id = existing.id.trim();
    let mut tp: Option<TakeProfitSpec> = None;
    let mut sl: Option<StopLossSpec> = None;
    let detached = open_orders.iter().filter(|ord| {
        !ord.status.is_terminal()
            && ord.id.trim() != existing_id
            && ord.parent_order_id.as_deref().map(str::trim) == Some(existing_id)
            && ord.side != existing.side
    });
    for leg in existing
        .legs
        .iter()
        .filter(|l| {
            !l.status.is_terminal() && l.id.trim() != existing_id && l.side != existing.side
        })
        .chain(detached)
    {
        match leg.order_type {
            OrderType::Limit if tp.is_none() => {
                if let Some(lp) = leg.limit_price.filter(|p| p.is_positive()) {
                    tp = Some(TakeProfitSpec { limit_price: lp });
                }
            }
            OrderType::Stop if sl.is_none() => {
                if let Some(sp) = leg.stop_price.filter(|p| p.is_positive()) {
                    sl = Some(StopLossSpec {
                        stop_price: sp,
                        limit_price: None,
                    });
                }
            }
            OrderType::StopLimit if sl.is_none() => {
                if let Some(sp) = leg.stop_price.filter(|p| p.is_positive()) {
                    sl = Some(StopLossSpec {
                        stop_price: sp,
                        limit_price: leg.limit_price.filter(|p| p.is_positive()),
                    });
                }
            }
            _ => {}
        }
    }

    match (tp, sl) {
        (Some(tp_spec), Some(sl_spec)) => (OrderClass::Bracket, Some(tp_spec), Some(sl_spec)),
        (tp_opt, sl_opt) => (OrderClass::Simple, tp_opt, sl_opt),
    }
}

/// Validate a [`ReplaceOrderRequest`] and merge it onto an existing open [`Order`] to produce the
/// effective post-replace [`OrderRequest`] for full non-bypassable Layer 1 + Layer 2 policy checks.
pub fn build_effective_replaced_order_request(
    existing: &Order,
    replace: &ReplaceOrderRequest,
) -> Result<OrderRequest, GatewayError> {
    build_effective_replaced_order_request_with_open_orders(existing, replace, &[])
}

/// Same as [`build_effective_replaced_order_request`], additionally searching `open_orders` for
/// detached child TP/SL legs when `existing.order_class == OrderClass::Bracket`.
pub fn build_effective_replaced_order_request_with_open_orders(
    existing: &Order,
    replace: &ReplaceOrderRequest,
    open_orders: &[Order],
) -> Result<OrderRequest, GatewayError> {
    if existing.status.is_terminal() {
        return Err(GatewayError::Conflict(format!(
            "cannot replace terminal order {:?} (status={})",
            existing.id, existing.raw_status
        )));
    }
    if let Some(q) = replace.qty {
        if !q.is_positive() {
            return Err(GatewayError::Validation(
                "replace qty must be strictly positive".to_string(),
            ));
        }
    }
    if let Some(lp) = replace.limit_price {
        if !lp.is_positive() {
            return Err(GatewayError::Validation(
                "replace limit_price must be strictly positive".to_string(),
            ));
        }
    }
    if let Some(sp) = replace.stop_price {
        if !sp.is_positive() {
            return Err(GatewayError::Validation(
                "replace stop_price must be strictly positive".to_string(),
            ));
        }
    }
    if let Some(slp) = replace.stop_limit_price {
        if !slp.is_positive() {
            return Err(GatewayError::Validation(
                "replace stop_limit_price must be strictly positive".to_string(),
            ));
        }
        if existing.order_type != OrderType::StopLimit {
            return Err(GatewayError::Validation(format!(
                "replace stop_limit_price is only valid for stop_limit orders (order {:?} has type={})",
                existing.id,
                existing.order_type.as_str()
            )));
        }
        if let Some(lp) = replace.limit_price {
            if lp != slp {
                return Err(GatewayError::Validation(format!(
                    "conflicting replace limit_price ({lp}) and stop_limit_price ({slp})"
                )));
            }
        }
    }
    if let Some(tr) = replace.trail {
        if !tr.is_positive() {
            return Err(GatewayError::Validation(
                "replace trail must be strictly positive".to_string(),
            ));
        }
    }
    let client_order_id = match replace.client_order_id.as_deref() {
        Some(cid) => validate_client_order_id(cid)?,
        None => {
            if existing.client_order_id.trim().is_empty() {
                format!("replace-{}", existing.id)
            } else {
                existing.client_order_id.clone()
            }
        }
    };

    let (qty, notional) = if let Some(new_q) = replace.qty {
        (Some(new_q), None)
    } else {
        (existing.qty, existing.notional)
    };
    let trail_price = if existing.order_type == OrderType::TrailingStop {
        replace.trail
    } else {
        None
    };
    let effective_limit_price = replace.effective_limit_price().or(existing.limit_price);
    let effective_stop_price = replace.stop_price.or(existing.stop_price);

    if existing.order_type == OrderType::StopLimit {
        if let (Some(sp), Some(lp)) = (effective_stop_price, effective_limit_price) {
            if existing.side == OrderSide::Sell && lp > sp {
                return Err(GatewayError::Validation(format!(
                    "sell stop_limit limit_price ({lp}) must be <= stop_price ({sp})"
                )));
            }
            if existing.side == OrderSide::Buy && lp < sp {
                return Err(GatewayError::Validation(format!(
                    "buy stop_limit limit_price ({lp}) must be >= stop_price ({sp})"
                )));
            }
        }
    }

    let (hydrated_class, hydrated_tp, hydrated_sl) =
        hydrate_bracket_legs_for_replace(existing, open_orders);

    Ok(OrderRequest {
        plugin_id: replace
            .plugin_id
            .clone()
            .or_else(|| Some(existing.plugin_id.clone())),
        symbol: existing.symbol.clone(),
        asset_class: Some(existing.asset_class.clone()),
        side: existing.side,
        order_type: existing.order_type,
        order_class: hydrated_class,
        time_in_force: replace.time_in_force.unwrap_or(existing.time_in_force),
        qty,
        notional,
        limit_price: effective_limit_price,
        stop_price: effective_stop_price,
        trail_percent: None,
        trail_price,
        extended_hours: existing.extended_hours,
        client_order_id,
        position_intent: existing.position_intent,
        take_profit: hydrated_tp,
        stop_loss: hydrated_sl,
        reference_price: effective_limit_price.or(effective_stop_price),
        extra: BTreeMap::new(),
    })
}

/// Bounded in-memory idempotency ledger mapping `(plugin_id, client_order_id)` -> submitted [`Order`].
#[derive(Debug)]
pub struct IdempotencyLedger {
    max_entries: usize,
    order_queue: VecDeque<(String, String)>,
    entries: HashMap<(String, String), Order>,
}

impl Default for IdempotencyLedger {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl IdempotencyLedger {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(16),
            order_queue: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    pub fn get(&self, plugin_id: &str, client_order_id: &str) -> Option<&Order> {
        self.entries
            .get(&(plugin_id.to_string(), client_order_id.to_string()))
    }

    /// Reverse lookup of `client_order_id` by broker `order_id` within a plugin scope,
    /// used to enrich fill records from brokers whose fill activity feeds omit `client_order_id`.
    pub fn find_client_order_id(&self, plugin_id: &str, order_id: &str) -> Option<String> {
        let oid = order_id.trim();
        if oid.is_empty() {
            return None;
        }
        self.entries
            .iter()
            .find(|((pid, _), ord)| pid == plugin_id && ord.id.trim() == oid)
            .map(|((_, cid), _)| cid.clone())
    }

    pub fn record(&mut self, plugin_id: &str, client_order_id: &str, order: Order) {
        let key = (plugin_id.to_string(), client_order_id.to_string());
        if !self.entries.contains_key(&key) {
            if self.order_queue.len() >= self.max_entries {
                if let Some(evicted) = self.order_queue.pop_front() {
                    self.entries.remove(&evicted);
                }
            }
            self.order_queue.push_back(key.clone());
        }
        self.entries.insert(key, order);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::OrderStatus;
    use std::collections::BTreeMap;

    fn sample_account(env: ExecutionEnvironment) -> Account {
        Account {
            plugin_id: "alpaca".to_string(),
            environment: env,
            account_id: "PA123456".to_string(),
            account_label: "***3456".to_string(),
            status: "ACTIVE".to_string(),
            currency: "USD".to_string(),
            cash: FixedDecimal::from_i64(50_000).unwrap(),
            buying_power: FixedDecimal::from_i64(100_000).unwrap(),
            equity: FixedDecimal::from_i64(100_000).unwrap(),
            non_marginable_buying_power: Some(FixedDecimal::from_i64(50_000).unwrap()),
            last_equity: Some(FixedDecimal::from_i64(100_000).unwrap()),
            options_trading_level: 2,
            shorting_enabled: true,
            trading_blocked: false,
            account_blocked: false,
            trade_suspended_by_user: false,
            pattern_day_trader: false,
            daytrade_count: 0,
        }
    }

    fn base_order(symbol: &str, side: OrderSide, qty: &str) -> OrderRequest {
        OrderRequest {
            plugin_id: None,
            symbol: symbol.to_string(),
            asset_class: None,
            side,
            order_type: OrderType::Limit,
            order_class: crate::types::OrderClass::Simple,
            time_in_force: TimeInForce::Day,
            qty: Some(FixedDecimal::from_str_exact(qty).unwrap()),
            notional: None,
            limit_price: Some(FixedDecimal::from_str_exact("450").unwrap()),
            stop_price: None,
            trail_percent: None,
            trail_price: None,
            extended_hours: false,
            client_order_id: "cid-brk-001".to_string(),
            position_intent: None,
            take_profit: None,
            stop_loss: None,
            reference_price: None,
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn canonical_brk_b_allowlist_and_oversell_matching() {
        let cfg = RiskPolicyConfig {
            allowed_symbols: vec!["BRK-B".to_string()],
            ..Default::default()
        };

        let pos = Position {
            symbol: "BRK.B".to_string(),
            broker_symbol: "BRK.B".to_string(),
            asset_class: AssetClass::UsEquity,
            qty: FixedDecimal::from_i64(10).unwrap(),
            avg_entry_price: FixedDecimal::from_i64(440).unwrap(),
            current_price: FixedDecimal::from_i64(450).unwrap(),
            market_value: FixedDecimal::from_i64(4_500).unwrap(),
            unrealized_pl: FixedDecimal::from_i64(100).unwrap(),
            cost_basis: None,
        };

        let ctx = PolicyContext {
            config: cfg,
            live_locks: LiveSafetyLocks::default(),
            plugin_environment: ExecutionEnvironment::Paper,
            kill_switch: KillSwitchState::default(),
            account: sample_account(ExecutionEnvironment::Paper),
            positions: vec![pos],
            asset: None,
            daily_pnl: FixedDecimal::ZERO,
            orders_submitted_today: 0,
            reference_price: None,
            market_clock: None,
            open_orders: Vec::new(),
            exclude_order_id: None,
            wash_sale_cooldowns: Vec::new(),
        };

        // Order using BRK.B matches allowlist BRK-B and sells 5 of 10 shares -> ALLOWED.
        let mut sell_ok = base_order("BRK.B", OrderSide::Sell, "5");
        sell_ok.position_intent = Some(PositionIntent::SellToClose);
        let d_ok = evaluate_pre_trade_policy(&sell_ok, &ctx);
        assert!(d_ok.allowed, "{:?}", d_ok.rejection_reasons);

        // Over-selling 15 shares of BRK-B against 10 BRK.B shares -> REJECTED!
        let mut sell_too_many = base_order("BRK-B", OrderSide::Sell, "15");
        sell_too_many.position_intent = Some(PositionIntent::SellToClose);
        let d_bad = evaluate_pre_trade_policy(&sell_too_many, &ctx);
        assert!(!d_bad.allowed);
        assert!(d_bad
            .rejection_reasons
            .iter()
            .any(|r| r.contains("closing_oversell_prevention")));
    }

    #[test]
    fn extended_hours_enforces_whole_share_limit_day() {
        // Explicit opt-out so this test exercises non-bracket extended-hours entry validation.
        let cfg = RiskPolicyConfig {
            require_bracket_on_entry: false,
            ..Default::default()
        };
        let ctx = PolicyContext {
            config: cfg,
            live_locks: LiveSafetyLocks::default(),
            plugin_environment: ExecutionEnvironment::Paper,
            kill_switch: KillSwitchState::default(),
            account: sample_account(ExecutionEnvironment::Paper),
            positions: vec![],
            asset: None,
            daily_pnl: FixedDecimal::ZERO,
            orders_submitted_today: 0,
            reference_price: Some(FixedDecimal::from_i64(200).unwrap()),
            market_clock: None,
            open_orders: Vec::new(),
            exclude_order_id: None,
            wash_sale_cooldowns: Vec::new(),
        };

        // Fractional extended-hours order rejected.
        let mut frac = base_order("AAPL", OrderSide::Buy, "1.5");
        frac.extended_hours = true;
        assert!(!evaluate_pre_trade_policy(&frac, &ctx).allowed);

        // Market extended-hours order rejected.
        let mut mkt = base_order("AAPL", OrderSide::Buy, "5");
        mkt.order_type = OrderType::Market;
        mkt.limit_price = None;
        mkt.extended_hours = true;
        assert!(!evaluate_pre_trade_policy(&mkt, &ctx).allowed);

        // GTC extended-hours order rejected.
        let mut gtc = base_order("AAPL", OrderSide::Buy, "5");
        gtc.time_in_force = TimeInForce::Gtc;
        gtc.extended_hours = true;
        assert!(!evaluate_pre_trade_policy(&gtc, &ctx).allowed);

        // Whole-share LIMIT + DAY extended-hours order allowed.
        let mut good = base_order("AAPL", OrderSide::Buy, "5");
        good.extended_hours = true;
        assert!(evaluate_pre_trade_policy(&good, &ctx).allowed);
    }

    #[test]
    fn covered_call_encumbrance_and_short_put_collateral() {
        let mut ctx = PolicyContext {
            config: RiskPolicyConfig::default(),
            live_locks: LiveSafetyLocks::default(),
            plugin_environment: ExecutionEnvironment::Paper,
            kill_switch: KillSwitchState::default(),
            account: sample_account(ExecutionEnvironment::Paper),
            positions: vec![
                Position {
                    symbol: "BRK.B".to_string(),
                    broker_symbol: "BRK.B".to_string(),
                    asset_class: AssetClass::UsEquity,
                    qty: FixedDecimal::from_i64(100).unwrap(),
                    avg_entry_price: FixedDecimal::from_i64(440).unwrap(),
                    current_price: FixedDecimal::from_i64(450).unwrap(),
                    market_value: FixedDecimal::from_i64(45_000).unwrap(),
                    unrealized_pl: FixedDecimal::from_i64(1_000).unwrap(),
                    cost_basis: None,
                },
                Position {
                    symbol: "BRKB261218C00460000".to_string(),
                    broker_symbol: "BRKB261218C00460000".to_string(),
                    asset_class: AssetClass::UsOption,
                    qty: FixedDecimal::from_i64(-1).unwrap(),
                    avg_entry_price: FixedDecimal::from_i64(5).unwrap(),
                    current_price: FixedDecimal::from_i64(4).unwrap(),
                    market_value: FixedDecimal::from_i64(-400).unwrap(),
                    unrealized_pl: FixedDecimal::from_i64(100).unwrap(),
                    cost_basis: None,
                },
            ],
            asset: None,
            daily_pnl: FixedDecimal::ZERO,
            orders_submitted_today: 0,
            reference_price: None,
            market_clock: None,
            open_orders: Vec::new(),
            exclude_order_id: None,
            wash_sale_cooldowns: Vec::new(),
        };

        // Attempting to write a SECOND short call when 100/100 shares are already encumbered -> REJECTED!
        let mut second_cc = base_order("BRKB261218C00470000", OrderSide::Sell, "1");
        second_cc.asset_class = Some(AssetClass::UsOption);
        second_cc.limit_price = Some(FixedDecimal::from_str_exact("3.50").unwrap());
        second_cc.position_intent = Some(PositionIntent::SellToOpen);
        let d1 = evaluate_pre_trade_policy(&second_cc, &ctx);
        assert!(!d1.allowed);
        assert!(d1
            .rejection_reasons
            .iter()
            .any(|r| r.contains("covered_call_share_encumbrance")));

        // Attempting to sell underlying BRK-B shares while covered call encumbers 100 shares -> REJECTED!
        let mut sell_underlying = base_order("BRK-B", OrderSide::Sell, "10");
        sell_underlying.position_intent = Some(PositionIntent::SellToClose);
        let d2 = evaluate_pre_trade_policy(&sell_underlying, &ctx);
        assert!(!d2.allowed);
        assert!(d2
            .rejection_reasons
            .iter()
            .any(|r| r.contains("covered_call_share_encumbrance")));

        // Cash-secured put exceeding buying power ($50,000 non-marginable) -> REJECTED!
        ctx.config.max_order_notional = FixedDecimal::from_i64(200_000).unwrap();
        let mut big_put = base_order("NVDA261218P00200000", OrderSide::Sell, "3"); // 3 * 200 * 100 = $60k > $50k
        big_put.asset_class = Some(AssetClass::UsOption);
        big_put.limit_price = Some(FixedDecimal::from_str_exact("4.00").unwrap());
        big_put.position_intent = Some(PositionIntent::SellToOpen);
        let d3 = evaluate_pre_trade_policy(&big_put, &ctx);
        assert!(!d3.allowed);
        assert!(d3
            .rejection_reasons
            .iter()
            .any(|r| r.contains("short_put_collateral")));
    }

    #[test]
    fn market_clock_enforces_overnight_premarket_afterhours_and_maintenance_break() {
        use crate::market_hours::{evaluate_us_market_clock, ScheduleMode};
        use chrono::DateTime;

        let parse_utc = |s: &str| {
            DateTime::parse_from_rfc3339(s)
                .unwrap()
                .with_timezone(&chrono::Utc)
        };

        let brk_overnight_asset = Asset {
            symbol: "BRK-B".to_string(),
            broker_symbol: "BRK.B".to_string(),
            asset_class: AssetClass::UsEquity,
            name: "Berkshire Hathaway B".to_string(),
            exchange: "NYSE".to_string(),
            status: "active".to_string(),
            tradable: true,
            marginable: true,
            shortable: true,
            easy_to_borrow: true,
            fractionable: true,
            overnight_tradable: true,
        };
        let non_overnight_asset = Asset {
            symbol: "ILLIQ".to_string(),
            broker_symbol: "ILLIQ".to_string(),
            overnight_tradable: false,
            ..brk_overnight_asset.clone()
        };

        // Sunday 21:41 ET (2026-12-07T02:41:50Z) -> overnight
        let overnight_clock =
            evaluate_us_market_clock(parse_utc("2026-12-07T02:41:50Z"), ScheduleMode::Mode23_5);
        assert_eq!(overnight_clock.session_phase, "overnight");

        // Explicit opt-out so this test exercises non-bracket extended-hours/overnight entries.
        let cfg = RiskPolicyConfig {
            require_bracket_on_entry: false,
            ..Default::default()
        };
        let mut ctx = PolicyContext {
            config: cfg,
            live_locks: LiveSafetyLocks::default(),
            plugin_environment: ExecutionEnvironment::Paper,
            kill_switch: KillSwitchState::default(),
            account: sample_account(ExecutionEnvironment::Paper),
            positions: vec![],
            asset: Some(brk_overnight_asset.clone()),
            daily_pnl: FixedDecimal::ZERO,
            orders_submitted_today: 0,
            reference_price: Some(FixedDecimal::from_i64(450).unwrap()),
            market_clock: Some(overnight_clock.clone()),
            open_orders: Vec::new(),
            exclude_order_id: None,
            wash_sale_cooldowns: Vec::new(),
        };

        // 1. BRK.B LIMIT + DAY + whole qty + extended_hours=true -> ALLOWED!
        let mut ok_overnight = base_order("BRK.B", OrderSide::Buy, "5");
        ok_overnight.extended_hours = true;
        let d_ok = evaluate_pre_trade_policy(&ok_overnight, &ctx);
        assert!(d_ok.allowed, "{:?}", d_ok.rejection_reasons);

        // 2. Overnight without extended_hours=true -> REJECTED!
        let no_ext = base_order("BRK.B", OrderSide::Buy, "5");
        let d_no_ext = evaluate_pre_trade_policy(&no_ext, &ctx);
        assert!(!d_no_ext.allowed);
        assert!(d_no_ext
            .rejection_reasons
            .iter()
            .any(|r| r.contains("extended_hours_required")));

        // 3. Non-overnight equity during overnight -> REJECTED with overnight_not_tradable!
        ctx.asset = Some(non_overnight_asset.clone());
        let mut illiq_ord = base_order("ILLIQ", OrderSide::Buy, "5");
        illiq_ord.extended_hours = true;
        let d_illiq = evaluate_pre_trade_policy(&illiq_ord, &ctx);
        assert!(!d_illiq.allowed);
        assert!(d_illiq
            .rejection_reasons
            .iter()
            .any(|r| r.contains("overnight_not_tradable")));

        // 4. Option during overnight -> REJECTED with options_regular_hours_only (without contradictory extended_hours_required)!
        ctx.asset = None;
        let mut opt_ord = base_order("NVDA261218C00140000", OrderSide::Buy, "1");
        opt_ord.asset_class = Some(AssetClass::UsOption);
        opt_ord.limit_price = Some(FixedDecimal::from_str_exact("5.00").unwrap());
        opt_ord.extended_hours = false;
        let d_opt = evaluate_pre_trade_policy(&opt_ord, &ctx);
        assert!(!d_opt.allowed);
        assert!(d_opt
            .rejection_reasons
            .iter()
            .any(|r| r.contains("options_regular_hours_only")));
        assert!(!d_opt
            .rejection_reasons
            .iter()
            .any(|r| r.contains("extended_hours_required")));

        // 5. Fractional and Market orders during overnight -> REJECTED!
        ctx.asset = Some(brk_overnight_asset.clone());
        let mut frac = base_order("BRK.B", OrderSide::Buy, "1.5");
        frac.extended_hours = true;
        assert!(evaluate_pre_trade_policy(&frac, &ctx)
            .rejection_reasons
            .iter()
            .any(|r| r.contains("extended_hours_whole_shares")));

        let mut mkt = base_order("BRK.B", OrderSide::Buy, "2");
        mkt.order_type = OrderType::Market;
        mkt.limit_price = None;
        mkt.extended_hours = true;
        assert!(evaluate_pre_trade_policy(&mkt, &ctx)
            .rejection_reasons
            .iter()
            .any(|r| r.contains("extended_hours_limit_only")));

        // 6. Pre-market allows non-overnight equity with LIMIT+DAY+extended_hours=true, rejects options!
        let pre_clock =
            evaluate_us_market_clock(parse_utc("2026-12-07T12:30:00Z"), ScheduleMode::Mode23_5);
        assert_eq!(pre_clock.session_phase, "pre_market");
        ctx.market_clock = Some(pre_clock);
        ctx.asset = Some(non_overnight_asset);
        assert!(evaluate_pre_trade_policy(&illiq_ord, &ctx).allowed);
        assert!(evaluate_pre_trade_policy(&opt_ord, &ctx)
            .rejection_reasons
            .iter()
            .any(|r| r.contains("options_regular_hours_only")));

        // 7. Daily maintenance break (20:30 ET) rejects opening orders with market_closed,
        //    but permits strictly risk-reducing closing orders!
        let mb_clock =
            evaluate_us_market_clock(parse_utc("2026-12-08T01:30:00Z"), ScheduleMode::Mode23_5);
        assert_eq!(mb_clock.session_phase, "maintenance_break");
        ctx.market_clock = Some(mb_clock);
        ctx.asset = Some(brk_overnight_asset);
        let d_mb = evaluate_pre_trade_policy(&ok_overnight, &ctx);
        assert!(!d_mb.allowed);
        assert!(d_mb
            .rejection_reasons
            .iter()
            .any(|r| r.contains("market_closed")));

        // Strictly risk-reducing close during maintenance break -> allowed
        ctx.positions = vec![Position {
            symbol: "BRK-B".to_string(),
            broker_symbol: "BRK.B".to_string(),
            asset_class: AssetClass::UsEquity,
            qty: FixedDecimal::from_i64(10).unwrap(),
            avg_entry_price: FixedDecimal::from_i64(440).unwrap(),
            current_price: FixedDecimal::from_i64(450).unwrap(),
            market_value: FixedDecimal::from_i64(4500).unwrap(),
            unrealized_pl: FixedDecimal::from_i64(100).unwrap(),
            cost_basis: None,
        }];
        let mut close_ord = base_order("BRK.B", OrderSide::Sell, "5");
        close_ord.position_intent = Some(PositionIntent::SellToClose);
        let d_mb_close = evaluate_pre_trade_policy(&close_ord, &ctx);
        assert!(d_mb_close.allowed, "{:?}", d_mb_close.rejection_reasons);

        // 8. Even a strictly risk-reducing option close during maintenance_break or closed
        //    MUST be rejected with options_regular_hours_only!
        ctx.positions.push(Position {
            symbol: "NVDA261218C00140000".to_string(),
            broker_symbol: "NVDA261218C00140000".to_string(),
            asset_class: AssetClass::UsOption,
            qty: FixedDecimal::from_i64(2).unwrap(),
            avg_entry_price: FixedDecimal::from_i64(5).unwrap(),
            current_price: FixedDecimal::from_i64(6).unwrap(),
            market_value: FixedDecimal::from_i64(1200).unwrap(),
            unrealized_pl: FixedDecimal::from_i64(200).unwrap(),
            cost_basis: None,
        });
        let mut opt_close = base_order("NVDA261218C00140000", OrderSide::Sell, "1");
        opt_close.asset_class = Some(AssetClass::UsOption);
        opt_close.limit_price = Some(FixedDecimal::from_str_exact("6.00").unwrap());
        opt_close.position_intent = Some(PositionIntent::SellToClose);
        let d_mb_opt = evaluate_pre_trade_policy(&opt_close, &ctx);
        assert!(!d_mb_opt.allowed);
        assert!(d_mb_opt
            .rejection_reasons
            .iter()
            .any(|r| r.contains("options_regular_hours_only")));

        let sat_clock =
            evaluate_us_market_clock(parse_utc("2026-12-12T17:00:00Z"), ScheduleMode::Mode23_5);
        assert_eq!(sat_clock.session_phase, "closed");
        ctx.market_clock = Some(sat_clock);
        let d_sat_opt = evaluate_pre_trade_policy(&opt_close, &ctx);
        assert!(!d_sat_opt.allowed);
        assert!(d_sat_opt
            .rejection_reasons
            .iter()
            .any(|r| r.contains("options_regular_hours_only")));
    }

    #[test]
    fn mandatory_bracket_on_entry_default_enforces_gtc_geometry_collars_and_allows_closes() {
        use crate::types::{StopLossSpec, TakeProfitSpec};

        // Default RiskPolicyConfig MUST require broker-native bracket protection on entry!
        let default_cfg = RiskPolicyConfig::default();
        assert!(default_cfg.require_bracket_on_entry);

        let mut ctx = PolicyContext {
            config: default_cfg,
            live_locks: LiveSafetyLocks::default(),
            plugin_environment: ExecutionEnvironment::Paper,
            kill_switch: KillSwitchState::default(),
            account: sample_account(ExecutionEnvironment::Paper),
            positions: vec![],
            asset: None,
            daily_pnl: FixedDecimal::ZERO,
            orders_submitted_today: 0,
            reference_price: Some(FixedDecimal::from_i64(200).unwrap()),
            market_clock: None,
            open_orders: Vec::new(),
            exclude_order_id: None,
            wash_sale_cooldowns: Vec::new(),
        };

        // 1. Naked simple equity BUY -> REJECTED by default!
        let naked_buy = base_order("AAPL", OrderSide::Buy, "5");
        let d_naked = evaluate_pre_trade_policy(&naked_buy, &ctx);
        assert!(!d_naked.allowed);
        assert!(d_naked
            .rejection_reasons
            .iter()
            .any(|r| r.contains("require_bracket_on_entry")));

        // 2. Extended-hours naked equity BUY -> REJECTED by default!
        let mut ext_buy = base_order("AAPL", OrderSide::Buy, "5");
        ext_buy.extended_hours = true;
        let d_ext = evaluate_pre_trade_policy(&ext_buy, &ctx);
        assert!(!d_ext.allowed);
        assert!(d_ext
            .rejection_reasons
            .iter()
            .any(|r| r.contains("bracket_no_extended_hours")));

        // 3. Valid GTC broker-native bracket equity BUY -> ALLOWED!
        let mut good_bracket = base_order("AAPL", OrderSide::Buy, "5");
        good_bracket.order_class = OrderClass::Bracket;
        good_bracket.time_in_force = TimeInForce::Gtc;
        good_bracket.limit_price = Some(FixedDecimal::from_i64(200).unwrap());
        good_bracket.take_profit = Some(TakeProfitSpec {
            limit_price: FixedDecimal::from_i64(225).unwrap(),
        });
        good_bracket.stop_loss = Some(StopLossSpec {
            stop_price: FixedDecimal::from_i64(188).unwrap(),
            limit_price: None,
        });
        let d_ok = evaluate_pre_trade_policy(&good_bracket, &ctx);
        assert!(d_ok.allowed, "{:?}", d_ok.rejection_reasons);

        // 4. DAY TIF on mandatory bracket -> REJECTED (must be GTC so legs persist across sessions)!
        let mut day_bracket = good_bracket.clone();
        day_bracket.time_in_force = TimeInForce::Day;
        let d_day = evaluate_pre_trade_policy(&day_bracket, &ctx);
        assert!(!d_day.allowed);
        assert!(d_day
            .rejection_reasons
            .iter()
            .any(|r| r.contains("bracket_tif_gtc")));

        // 5. Adversarial fake wide stop ($1 stop on $200 stock = 99.5% stop) -> REJECTED by collar!
        let mut fake_stop = good_bracket.clone();
        fake_stop.stop_loss = Some(StopLossSpec {
            stop_price: FixedDecimal::from_i64(1).unwrap(),
            limit_price: None,
        });
        let d_fake = evaluate_pre_trade_policy(&fake_stop, &ctx);
        assert!(!d_fake.allowed);
        assert!(d_fake
            .rejection_reasons
            .iter()
            .any(|r| r.contains("bracket_stop_collar")));

        // 6. Inverted TP/SL geometry -> REJECTED!
        let mut inverted = good_bracket.clone();
        inverted.take_profit = Some(TakeProfitSpec {
            limit_price: FixedDecimal::from_i64(190).unwrap(),
        });
        let d_inv = evaluate_pre_trade_policy(&inverted, &ctx);
        assert!(!d_inv.allowed);
        assert!(d_inv
            .rejection_reasons
            .iter()
            .any(|r| r.contains("bracket_leg_geometry")));

        // 7. Fractional bracket qty -> REJECTED!
        let mut frac_bracket = good_bracket.clone();
        frac_bracket.qty = Some(FixedDecimal::from_str_exact("1.5").unwrap());
        let d_frac = evaluate_pre_trade_policy(&frac_bracket, &ctx);
        assert!(!d_frac.allowed);
        assert!(d_frac
            .rejection_reasons
            .iter()
            .any(|r| r.contains("bracket_whole_shares")));

        // 8. Defined-risk long option (order_class=simple, DAY) -> ALLOWED (options don't support brackets on Alpaca),
        //    while order_class=bracket on option -> REJECTED cleanly!
        let mut long_opt = base_order("AAPL261218C00210000", OrderSide::Buy, "1");
        long_opt.asset_class = Some(AssetClass::UsOption);
        long_opt.limit_price = Some(FixedDecimal::from_str_exact("5.00").unwrap());
        long_opt.position_intent = Some(PositionIntent::BuyToOpen);
        let d_opt = evaluate_pre_trade_policy(&long_opt, &ctx);
        assert!(d_opt.allowed, "{:?}", d_opt.rejection_reasons);

        let mut bracket_opt = long_opt.clone();
        bracket_opt.order_class = OrderClass::Bracket;
        bracket_opt.take_profit = Some(TakeProfitSpec {
            limit_price: FixedDecimal::from_str_exact("8.00").unwrap(),
        });
        bracket_opt.stop_loss = Some(StopLossSpec {
            stop_price: FixedDecimal::from_str_exact("3.00").unwrap(),
            limit_price: None,
        });
        let d_opt_br = evaluate_pre_trade_policy(&bracket_opt, &ctx);
        assert!(!d_opt_br.allowed);
        assert!(d_opt_br
            .rejection_reasons
            .iter()
            .any(|r| r.contains("option_bracket_unsupported")));

        // 9. Strictly risk-reducing closing SELL -> ALLOWED without bracket (even during kill-switch)!
        ctx.positions.push(Position {
            symbol: "AAPL".to_string(),
            broker_symbol: "AAPL".to_string(),
            asset_class: AssetClass::UsEquity,
            qty: FixedDecimal::from_i64(10).unwrap(),
            avg_entry_price: FixedDecimal::from_i64(195).unwrap(),
            current_price: FixedDecimal::from_i64(200).unwrap(),
            market_value: FixedDecimal::from_i64(2000).unwrap(),
            unrealized_pl: FixedDecimal::from_i64(50).unwrap(),
            cost_basis: None,
        });
        ctx.kill_switch.enabled = true;
        ctx.kill_switch.allow_risk_reducing_closes = true;
        let mut close_sell = base_order("AAPL", OrderSide::Sell, "10");
        close_sell.position_intent = Some(PositionIntent::SellToClose);
        let d_close = evaluate_pre_trade_policy(&close_sell, &ctx);
        assert!(d_close.allowed, "{:?}", d_close.rejection_reasons);
    }

    #[test]
    fn extended_hours_rejects_oto_oco_and_allows_inplace_rth_closing_replace() {
        let mut ctx = PolicyContext {
            config: RiskPolicyConfig {
                allow_extended_hours: true,
                require_bracket_on_entry: true,
                max_order_notional: FixedDecimal::from_i64(50_000).unwrap(),
                max_single_position_pct: FixedDecimal::from_str_exact("0.50").unwrap(),
                ..RiskPolicyConfig::default()
            },
            live_locks: LiveSafetyLocks::default(),
            plugin_environment: ExecutionEnvironment::Paper,
            kill_switch: KillSwitchState::default(),
            account: sample_account(ExecutionEnvironment::Paper),
            positions: vec![Position {
                symbol: "AAPL".to_string(),
                broker_symbol: "AAPL".to_string(),
                asset_class: AssetClass::UsEquity,
                qty: FixedDecimal::from_i64(10).unwrap(),
                avg_entry_price: FixedDecimal::from_i64(195).unwrap(),
                current_price: FixedDecimal::from_i64(200).unwrap(),
                market_value: FixedDecimal::from_i64(2000).unwrap(),
                unrealized_pl: FixedDecimal::from_i64(50).unwrap(),
                cost_basis: None,
            }],
            asset: Some(Asset {
                symbol: "AAPL".to_string(),
                broker_symbol: "AAPL".to_string(),
                asset_class: AssetClass::UsEquity,
                name: "Apple".to_string(),
                exchange: "NASDAQ".to_string(),
                status: "active".to_string(),
                tradable: true,
                marginable: true,
                shortable: true,
                easy_to_borrow: true,
                fractionable: true,
                overnight_tradable: true,
            }),
            daily_pnl: FixedDecimal::ZERO,
            orders_submitted_today: 0,
            reference_price: Some(FixedDecimal::from_i64(200).unwrap()),
            market_clock: Some(MarketClock {
                timestamp_utc: "2026-12-08T22:00:00Z".to_string(),
                is_open: false,
                next_open_utc: "2026-12-09T14:30:00Z".to_string(),
                next_close_utc: "2026-12-09T21:00:00Z".to_string(),
                session_phase: "after_hours".to_string(),
                can_trade_equities: true,
                can_trade_options: false,
                is_extended_hours: true,
                schedule_mode: "23_5".to_string(),
            }),
            open_orders: Vec::new(),
            exclude_order_id: None,
            wash_sale_cooldowns: Vec::new(),
        };

        // 1. OCO order with extended_hours=true MUST be rejected with extended_hours_simple_only.
        let mut oco_ext = base_order("AAPL", OrderSide::Sell, "10");
        oco_ext.position_intent = Some(PositionIntent::SellToClose);
        oco_ext.order_class = OrderClass::Oco;
        oco_ext.extended_hours = true;
        oco_ext.time_in_force = TimeInForce::Day;
        oco_ext.limit_price = Some(FixedDecimal::from_i64(205).unwrap());
        let d_oco = evaluate_pre_trade_policy(&oco_ext, &ctx);
        assert!(!d_oco.allowed);
        assert!(
            d_oco
                .rejection_reasons
                .iter()
                .any(|r| r.contains("extended_hours_simple_only")),
            "expected extended_hours_simple_only, got {:?}",
            d_oco.rejection_reasons
        );

        // 2. Replacing an existing resting GTC RTH-only closing exit during after_hours -> ALLOWED!
        ctx.exclude_order_id = Some("ord-existing-gtc-exit".to_string());
        let mut gtc_exit_replace = base_order("AAPL", OrderSide::Sell, "10");
        gtc_exit_replace.position_intent = Some(PositionIntent::SellToClose);
        gtc_exit_replace.extended_hours = false;
        gtc_exit_replace.time_in_force = TimeInForce::Gtc;
        gtc_exit_replace.limit_price = Some(FixedDecimal::from_i64(206).unwrap());
        let d_rep = evaluate_pre_trade_policy(&gtc_exit_replace, &ctx);
        assert!(d_rep.allowed, "{:?}", d_rep.rejection_reasons);

        // 3. Replacing an existing resting GTC RTH-only OPENING buy during after_hours -> STILL REJECTED!
        let mut gtc_open_replace = base_order("AAPL", OrderSide::Buy, "5");
        gtc_open_replace.extended_hours = false;
        gtc_open_replace.time_in_force = TimeInForce::Gtc;
        gtc_open_replace.limit_price = Some(FixedDecimal::from_i64(198).unwrap());
        let d_open_rep = evaluate_pre_trade_policy(&gtc_open_replace, &ctx);
        assert!(!d_open_rep.allowed);
        assert!(d_open_rep
            .rejection_reasons
            .iter()
            .any(|r| r.contains("extended_hours_required")));

        // 4. Closed / maintenance_break sessions MUST also reject OCO/OTO with extended_hours=true!
        ctx.exclude_order_id = None;
        for phase in ["maintenance_break", "closed"] {
            ctx.market_clock = Some(MarketClock {
                timestamp_utc: "2026-12-08T21:15:00Z".to_string(),
                is_open: false,
                next_open_utc: "2026-12-09T14:30:00Z".to_string(),
                next_close_utc: "2026-12-09T21:00:00Z".to_string(),
                session_phase: phase.to_string(),
                can_trade_equities: false,
                can_trade_options: false,
                is_extended_hours: false,
                schedule_mode: "23_5".to_string(),
            });
            for cls in [OrderClass::Oco, OrderClass::Oto] {
                let mut closed_complex_ext = oco_ext.clone();
                closed_complex_ext.order_class = cls;
                let d_closed = evaluate_pre_trade_policy(&closed_complex_ext, &ctx);
                assert!(
                    !d_closed.allowed,
                    "expected {phase} rejection for {cls:?} with extended_hours=true"
                );
                assert!(
                    d_closed
                        .rejection_reasons
                        .iter()
                        .any(|r| r.contains("extended_hours_simple_only")),
                    "expected extended_hours_simple_only during {phase} for {cls:?}, got {:?}",
                    d_closed.rejection_reasons
                );
            }
        }

        // 5. No-clock fallback MUST reject extended_hours=true when notional is present alongside qty.
        ctx.market_clock = None;
        let mut notional_ext = base_order("AAPL", OrderSide::Sell, "10");
        notional_ext.position_intent = Some(PositionIntent::SellToClose);
        notional_ext.extended_hours = true;
        notional_ext.time_in_force = TimeInForce::Day;
        notional_ext.limit_price = Some(FixedDecimal::from_i64(205).unwrap());
        notional_ext.notional = Some(FixedDecimal::from_i64(2050).unwrap());
        let d_notional = evaluate_pre_trade_policy(&notional_ext, &ctx);
        assert!(!d_notional.allowed);
        assert!(
            d_notional
                .rejection_reasons
                .iter()
                .any(|r| r.contains("extended_hours_whole_shares")),
            "expected extended_hours_whole_shares in no-clock fallback, got {:?}",
            d_notional.rejection_reasons
        );
    }

    #[test]
    fn extended_hours_allows_rth_queued_protective_exits_and_blocks_unsafe_orders() {
        use crate::types::{StopLossSpec, TakeProfitSpec};

        for phase in ["pre_market", "after_hours", "overnight"] {
            for allow_ext in [true, false] {
                let mut ctx = PolicyContext {
                    config: RiskPolicyConfig {
                        allow_extended_hours: allow_ext,
                        require_bracket_on_entry: true,
                        max_order_notional: FixedDecimal::from_i64(50_000).unwrap(),
                        max_single_position_pct: FixedDecimal::from_str_exact("0.50").unwrap(),
                        ..RiskPolicyConfig::default()
                    },
                    live_locks: LiveSafetyLocks::default(),
                    plugin_environment: ExecutionEnvironment::Paper,
                    kill_switch: KillSwitchState::default(),
                    account: sample_account(ExecutionEnvironment::Paper),
                    positions: vec![
                        Position {
                            symbol: "SPXU".to_string(),
                            broker_symbol: "SPXU".to_string(),
                            asset_class: AssetClass::UsEquity,
                            qty: FixedDecimal::from_i64(5).unwrap(),
                            avg_entry_price: FixedDecimal::from_i64(20).unwrap(),
                            current_price: FixedDecimal::from_i64(20).unwrap(),
                            market_value: FixedDecimal::from_i64(100).unwrap(),
                            unrealized_pl: FixedDecimal::ZERO,
                            cost_basis: None,
                        },
                        Position {
                            symbol: "SPXU261218C00025000".to_string(),
                            broker_symbol: "SPXU261218C00025000".to_string(),
                            asset_class: AssetClass::UsOption,
                            qty: FixedDecimal::from_i64(2).unwrap(),
                            avg_entry_price: FixedDecimal::from_i64(2).unwrap(),
                            current_price: FixedDecimal::from_i64(2).unwrap(),
                            market_value: FixedDecimal::from_i64(400).unwrap(),
                            unrealized_pl: FixedDecimal::ZERO,
                            cost_basis: None,
                        },
                    ],
                    asset: Some(Asset {
                        symbol: "SPXU".to_string(),
                        broker_symbol: "SPXU".to_string(),
                        asset_class: AssetClass::UsEquity,
                        name: "SPXU".to_string(),
                        exchange: "ARCA".to_string(),
                        status: "active".to_string(),
                        tradable: true,
                        marginable: true,
                        shortable: true,
                        easy_to_borrow: true,
                        fractionable: true,
                        overnight_tradable: false,
                    }),
                    daily_pnl: FixedDecimal::ZERO,
                    orders_submitted_today: 0,
                    reference_price: Some(FixedDecimal::from_i64(20).unwrap()),
                    market_clock: Some(MarketClock {
                        timestamp_utc: "2026-12-15T23:47:53Z".to_string(),
                        is_open: false,
                        next_open_utc: "2026-12-16T14:30:00Z".to_string(),
                        next_close_utc: "2026-12-16T21:00:00Z".to_string(),
                        session_phase: phase.to_string(),
                        can_trade_equities: true,
                        can_trade_options: false,
                        is_extended_hours: true,
                        schedule_mode: "23_5".to_string(),
                    }),
                    open_orders: Vec::new(),
                    exclude_order_id: None,
                    wash_sale_cooldowns: Vec::new(),
                };

                // 1. New strictly risk-reducing GTC OCO exit (extended_hours=false) -> ALLOWED
                //    in pre_market/after_hours/overnight regardless of allow_extended_hours!
                let mut oco_exit = base_order("SPXU", OrderSide::Sell, "5");
                oco_exit.position_intent = Some(PositionIntent::SellToClose);
                oco_exit.order_class = OrderClass::Oco;
                oco_exit.time_in_force = TimeInForce::Gtc;
                oco_exit.extended_hours = false;
                oco_exit.limit_price = Some(FixedDecimal::from_i64(22).unwrap());
                oco_exit.take_profit = Some(TakeProfitSpec {
                    limit_price: FixedDecimal::from_i64(22).unwrap(),
                });
                oco_exit.stop_loss = Some(StopLossSpec {
                    stop_price: FixedDecimal::from_i64(18).unwrap(),
                    limit_price: None,
                });
                let d_oco = evaluate_pre_trade_policy(&oco_exit, &ctx);
                assert!(
                    d_oco.allowed,
                    "expected GTC OCO protective exit allowed in {phase} (allow_ext={allow_ext}), got {:?}",
                    d_oco.rejection_reasons
                );

                // 2. Standalone protective Stop, StopLimit, TrailingStop, and GTC Limit close -> ALLOWED!
                let mut stop_exit = base_order("SPXU", OrderSide::Sell, "5");
                stop_exit.position_intent = Some(PositionIntent::SellToClose);
                stop_exit.order_type = OrderType::Stop;
                stop_exit.time_in_force = TimeInForce::Gtc;
                stop_exit.extended_hours = false;
                stop_exit.limit_price = None;
                stop_exit.stop_price = Some(FixedDecimal::from_i64(18).unwrap());
                assert!(
                    evaluate_pre_trade_policy(&stop_exit, &ctx).allowed,
                    "Stop close must be allowed in {phase}"
                );

                let mut stop_lim_exit = stop_exit.clone();
                stop_lim_exit.order_type = OrderType::StopLimit;
                stop_lim_exit.limit_price = Some(FixedDecimal::from_str_exact("17.90").unwrap());
                assert!(
                    evaluate_pre_trade_policy(&stop_lim_exit, &ctx).allowed,
                    "StopLimit close must be allowed in {phase}"
                );

                let mut trail_exit = base_order("SPXU", OrderSide::Sell, "5");
                trail_exit.position_intent = Some(PositionIntent::SellToClose);
                trail_exit.order_type = OrderType::TrailingStop;
                trail_exit.time_in_force = TimeInForce::Day;
                trail_exit.extended_hours = false;
                trail_exit.limit_price = None;
                trail_exit.trail_percent = Some(FixedDecimal::from_i64(5).unwrap());
                assert!(
                    evaluate_pre_trade_policy(&trail_exit, &ctx).allowed,
                    "TrailingStop close must be allowed in {phase}"
                );

                let mut gtc_lim_exit = base_order("SPXU", OrderSide::Sell, "5");
                gtc_lim_exit.position_intent = Some(PositionIntent::SellToClose);
                gtc_lim_exit.order_type = OrderType::Limit;
                gtc_lim_exit.time_in_force = TimeInForce::Gtc;
                gtc_lim_exit.extended_hours = false;
                gtc_lim_exit.limit_price = Some(FixedDecimal::from_i64(22).unwrap());
                assert!(
                    evaluate_pre_trade_policy(&gtc_lim_exit, &ctx).allowed,
                    "GTC Limit close must be allowed in {phase}"
                );

                // 3. OCO with extended_hours=true -> STILL REJECTED!
                let mut oco_ext = oco_exit.clone();
                oco_ext.extended_hours = true;
                oco_ext.time_in_force = TimeInForce::Day;
                let d_oco_ext = evaluate_pre_trade_policy(&oco_ext, &ctx);
                assert!(!d_oco_ext.allowed);
                if allow_ext {
                    assert!(d_oco_ext
                        .rejection_reasons
                        .iter()
                        .any(|r| r.contains("extended_hours_simple_only")));
                }

                // 4. Opening BUY (not risk_reducing) with GTC + extended_hours=false -> STILL REJECTED!
                let mut open_gtc = base_order("SPXU", OrderSide::Buy, "5");
                open_gtc.time_in_force = TimeInForce::Gtc;
                open_gtc.extended_hours = false;
                open_gtc.limit_price = Some(FixedDecimal::from_i64(20).unwrap());
                let d_open = evaluate_pre_trade_policy(&open_gtc, &ctx);
                assert!(!d_open.allowed);
                if allow_ext {
                    assert!(d_open
                        .rejection_reasons
                        .iter()
                        .any(|r| r.contains("extended_hours_required")));
                }

                // 5. Oversell OCO (qty=6 > held=5 -> NOT risk_reducing) -> STILL REJECTED!
                let mut oversell_oco = oco_exit.clone();
                oversell_oco.qty = Some(FixedDecimal::from_i64(6).unwrap());
                let d_over = evaluate_pre_trade_policy(&oversell_oco, &ctx);
                assert!(!d_over.allowed);
                if allow_ext {
                    assert!(d_over
                        .rejection_reasons
                        .iter()
                        .any(|r| r.contains("extended_hours_required")));
                }

                // 6. Accidental DAY Simple Limit & DAY Simple Market close missing extended_hours=true -> STILL REJECTED!
                let mut day_lim_close = base_order("SPXU", OrderSide::Sell, "5");
                day_lim_close.position_intent = Some(PositionIntent::SellToClose);
                day_lim_close.order_type = OrderType::Limit;
                day_lim_close.time_in_force = TimeInForce::Day;
                day_lim_close.extended_hours = false;
                day_lim_close.limit_price = Some(FixedDecimal::from_i64(20).unwrap());
                let d_day_lim = evaluate_pre_trade_policy(&day_lim_close, &ctx);
                assert!(!d_day_lim.allowed);
                if allow_ext {
                    assert!(d_day_lim
                        .rejection_reasons
                        .iter()
                        .any(|r| r.contains("extended_hours_required")));
                }

                let mut day_mkt_close = day_lim_close.clone();
                day_mkt_close.order_type = OrderType::Market;
                day_mkt_close.limit_price = None;
                let d_day_mkt = evaluate_pre_trade_policy(&day_mkt_close, &ctx);
                assert!(!d_day_mkt.allowed);
                if allow_ext {
                    assert!(d_day_mkt
                        .rejection_reasons
                        .iter()
                        .any(|r| r.contains("extended_hours_required")));
                }

                // 7. Risk-reducing US Option close -> STILL REJECTED with options_regular_hours_only!
                ctx.asset = None;
                let mut opt_close = base_order("SPXU261218C00025000", OrderSide::Sell, "1");
                opt_close.asset_class = Some(AssetClass::UsOption);
                opt_close.position_intent = Some(PositionIntent::SellToClose);
                opt_close.order_type = OrderType::Stop;
                opt_close.time_in_force = TimeInForce::Gtc;
                opt_close.extended_hours = false;
                opt_close.limit_price = None;
                opt_close.stop_price = Some(FixedDecimal::from_str_exact("1.50").unwrap());
                let d_opt = evaluate_pre_trade_policy(&opt_close, &ctx);
                assert!(!d_opt.allowed);
                assert!(d_opt
                    .rejection_reasons
                    .iter()
                    .any(|r| r.contains("options_regular_hours_only")));

                // 8. Sell Bracket / Oto (can re-open opposite-side risk via child legs),
                //    Simple Market+GTC, and OCO with Market or IOC MUST ALL be rejected!
                let mut sell_bracket = base_order("SPXU", OrderSide::Sell, "5");
                sell_bracket.position_intent = Some(PositionIntent::SellToClose);
                sell_bracket.order_class = OrderClass::Bracket;
                sell_bracket.order_type = OrderType::Limit;
                sell_bracket.time_in_force = TimeInForce::Gtc;
                sell_bracket.extended_hours = false;
                sell_bracket.limit_price = Some(FixedDecimal::from_i64(20).unwrap());
                sell_bracket.take_profit = Some(TakeProfitSpec {
                    limit_price: FixedDecimal::from_i64(18).unwrap(),
                });
                sell_bracket.stop_loss = Some(StopLossSpec {
                    stop_price: FixedDecimal::from_i64(22).unwrap(),
                    limit_price: None,
                });
                let d_br = evaluate_pre_trade_policy(&sell_bracket, &ctx);
                assert!(!d_br.allowed, "Sell Bracket GTC must be rejected in {phase}");
                if allow_ext {
                    assert!(d_br
                        .rejection_reasons
                        .iter()
                        .any(|r| r.contains("extended_hours_required")));
                }

                let mut sell_oto = sell_bracket.clone();
                sell_oto.order_class = OrderClass::Oto;
                sell_oto.stop_loss = None;
                let d_oto = evaluate_pre_trade_policy(&sell_oto, &ctx);
                assert!(!d_oto.allowed, "Sell Oto GTC must be rejected in {phase}");
                if allow_ext {
                    assert!(d_oto
                        .rejection_reasons
                        .iter()
                        .any(|r| r.contains("extended_hours_required")));
                }

                let mut gtc_mkt = base_order("SPXU", OrderSide::Sell, "5");
                gtc_mkt.position_intent = Some(PositionIntent::SellToClose);
                gtc_mkt.order_class = OrderClass::Simple;
                gtc_mkt.order_type = OrderType::Market;
                gtc_mkt.time_in_force = TimeInForce::Gtc;
                gtc_mkt.extended_hours = false;
                gtc_mkt.limit_price = None;
                let d_gmkt = evaluate_pre_trade_policy(&gtc_mkt, &ctx);
                assert!(!d_gmkt.allowed, "Simple Market+GTC must be rejected in {phase}");
                if allow_ext {
                    assert!(d_gmkt
                        .rejection_reasons
                        .iter()
                        .any(|r| r.contains("extended_hours_required")));
                }

                let mut oco_mkt = oco_exit.clone();
                oco_mkt.order_type = OrderType::Market;
                oco_mkt.limit_price = None;
                let d_omkt = evaluate_pre_trade_policy(&oco_mkt, &ctx);
                assert!(!d_omkt.allowed, "OCO Market must be rejected in {phase}");
                if allow_ext {
                    assert!(d_omkt
                        .rejection_reasons
                        .iter()
                        .any(|r| r.contains("extended_hours_required")));
                }

                let mut oco_ioc = oco_exit.clone();
                oco_ioc.time_in_force = TimeInForce::Ioc;
                let d_oioc = evaluate_pre_trade_policy(&oco_ioc, &ctx);
                assert!(!d_oioc.allowed, "OCO IOC must be rejected in {phase}");
                if allow_ext {
                    assert!(d_oioc
                        .rejection_reasons
                        .iter()
                        .any(|r| r.contains("extended_hours_required")));
                }
            }
        }
    }

    #[test]
    fn target_invested_cap_enforces_permanent_ceiling_and_allows_trims() {
        let make_pos = |sym: &str, qty: i64, px: i64| Position {
            symbol: sym.to_string(),
            broker_symbol: sym.to_string(),
            asset_class: AssetClass::UsEquity,
            qty: FixedDecimal::from_i64(qty).unwrap(),
            avg_entry_price: FixedDecimal::from_i64(px).unwrap(),
            current_price: FixedDecimal::from_i64(px).unwrap(),
            market_value: FixedDecimal::from_i64(qty * px).unwrap(),
            unrealized_pl: FixedDecimal::ZERO,
            cost_basis: None,
        };
        let make_ctx =
            |cap: Option<i64>, equity: i64, positions: Vec<Position>, open_orders: Vec<Order>| {
                let mut acct = sample_account(ExecutionEnvironment::Paper);
                acct.equity = FixedDecimal::from_i64(equity).unwrap();
                acct.cash = FixedDecimal::from_i64(equity).unwrap();
                acct.buying_power = FixedDecimal::from_i64(equity).unwrap();
                acct.non_marginable_buying_power = Some(FixedDecimal::from_i64(equity).unwrap());
                acct.last_equity = Some(FixedDecimal::from_i64(equity).unwrap());
                PolicyContext {
                    config: RiskPolicyConfig {
                        require_bracket_on_entry: false,
                        allow_short_equity: true,
                        max_single_position_pct: FixedDecimal::ONE,
                        max_order_notional: FixedDecimal::from_i64(50_000).unwrap(),
                        target_invested_cap_usd: cap.map(|c| FixedDecimal::from_i64(c).unwrap()),
                        ..Default::default()
                    },
                    live_locks: LiveSafetyLocks::default(),
                    plugin_environment: ExecutionEnvironment::Paper,
                    kill_switch: KillSwitchState::default(),
                    account: acct,
                    positions,
                    asset: None,
                    daily_pnl: FixedDecimal::ZERO,
                    orders_submitted_today: 0,
                    reference_price: None,
                    market_clock: None,
                    open_orders,
                    exclude_order_id: None,
                    wash_sale_cooldowns: Vec::new(),
                }
            };

        // 1. Above cap ($4,200 invested vs $2,000 cap): opening BUY blocked; trim SELL allowed.
        let ctx_over = make_ctx(
            Some(2_000),
            5_000,
            vec![make_pos("AAPL", 42, 100)],
            Vec::new(),
        );
        let mut buy_over = base_order("MSFT", OrderSide::Buy, "1");
        buy_over.limit_price = Some(FixedDecimal::from_i64(100).unwrap());
        let d_buy_over = evaluate_pre_trade_policy(&buy_over, &ctx_over);
        assert!(!d_buy_over.allowed);
        assert!(d_buy_over
            .rejection_reasons
            .iter()
            .any(|r| r.contains("target_invested_cap_usd")));

        let mut trim_over = base_order("AAPL", OrderSide::Sell, "22");
        trim_over.limit_price = Some(FixedDecimal::from_i64(100).unwrap());
        assert!(evaluate_pre_trade_policy(&trim_over, &ctx_over).allowed);

        // 2. Cross-zero sell exceeding held long (long 15 @ $100, sell 40 -> short 25) is rejected.
        let ctx_flip = make_ctx(
            Some(2_000),
            5_000,
            vec![make_pos("AAPL", 15, 100)],
            Vec::new(),
        );
        let mut flip_sell = base_order("AAPL", OrderSide::Sell, "40");
        flip_sell.limit_price = Some(FixedDecimal::from_i64(100).unwrap());
        let d_flip = evaluate_pre_trade_policy(&flip_sell, &ctx_flip);
        assert!(!d_flip.allowed);
        assert!(d_flip
            .rejection_reasons
            .iter()
            .any(|r| r.contains("target_invested_cap_usd")));

        // 3. Realized gains lifting equity to $6,500 do NOT expand headroom ($1,800 deployed -> $200 max).
        let ctx_gain = make_ctx(
            Some(2_000),
            6_500,
            vec![make_pos("AAPL", 18, 100)],
            Vec::new(),
        );
        let mut buy_200 = base_order("MSFT", OrderSide::Buy, "2");
        buy_200.limit_price = Some(FixedDecimal::from_i64(100).unwrap());
        assert!(evaluate_pre_trade_policy(&buy_200, &ctx_gain).allowed);
        let mut buy_300 = base_order("MSFT", OrderSide::Buy, "3");
        buy_300.limit_price = Some(FixedDecimal::from_i64(100).unwrap());
        assert!(!evaluate_pre_trade_policy(&buy_300, &ctx_gain).allowed);

        // 4. Pending open buy order ($150) reduces $200 headroom to $50.
        let pending_buy = Order {
            id: "ord-pending-1".to_string(),
            client_order_id: "cid-pending-1".to_string(),
            plugin_id: "alpaca".to_string(),
            symbol: "NVDA".to_string(),
            broker_symbol: "NVDA".to_string(),
            asset_class: AssetClass::UsEquity,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            order_class: OrderClass::Simple,
            time_in_force: TimeInForce::Day,
            qty: Some(FixedDecimal::from_i64(1).unwrap()),
            notional: None,
            filled_qty: FixedDecimal::ZERO,
            filled_avg_price: None,
            limit_price: Some(FixedDecimal::from_i64(150).unwrap()),
            stop_price: None,
            extended_hours: false,
            status: crate::OrderStatus::New,
            raw_status: "new".to_string(),
            position_intent: Some(PositionIntent::BuyToOpen),
            submitted_at_utc: None,
            filled_at_utc: None,
            parent_order_id: None,
            legs: Vec::new(),
        };
        let ctx_pending = make_ctx(
            Some(2_000),
            6_500,
            vec![make_pos("AAPL", 18, 100)],
            vec![pending_buy],
        );
        let mut buy_100 = base_order("MSFT", OrderSide::Buy, "1");
        buy_100.limit_price = Some(FixedDecimal::from_i64(100).unwrap());
        assert!(!evaluate_pre_trade_policy(&buy_100, &ctx_pending).allowed);

        // 5. Uncapped (`None`) permits opening order; negative cap fails closed.
        let ctx_uncapped = make_ctx(None, 6_500, vec![make_pos("AAPL", 42, 100)], Vec::new());
        assert!(evaluate_pre_trade_policy(&buy_300, &ctx_uncapped).allowed);
        let ctx_neg = make_ctx(Some(-1), 6_500, Vec::new(), Vec::new());
        let d_neg = evaluate_pre_trade_policy(&buy_100, &ctx_neg);
        assert!(!d_neg.allowed);
        assert!(d_neg
            .rejection_reasons
            .iter()
            .any(|r| r.contains("non-negative")));
    }

    #[test]
    fn resting_short_call_encumbrance_and_invested_cap_edge_cases() {
        let make_pos = |sym: &str, ac: AssetClass, qty: i64, px: i64, mv: i64| Position {
            symbol: sym.to_string(),
            broker_symbol: sym.to_string(),
            asset_class: ac,
            qty: FixedDecimal::from_i64(qty).unwrap(),
            avg_entry_price: FixedDecimal::from_i64(px).unwrap(),
            current_price: FixedDecimal::from_i64(px).unwrap(),
            market_value: FixedDecimal::from_i64(mv).unwrap(),
            unrealized_pl: FixedDecimal::ZERO,
            cost_basis: None,
        };
        let make_ord = |id: &str,
                        sym: &str,
                        ac: AssetClass,
                        side: OrderSide,
                        qty: i64,
                        limit: Option<i64>,
                        intent: Option<PositionIntent>,
                        parent: Option<&str>| Order {
            id: id.to_string(),
            client_order_id: format!("cid-{id}"),
            plugin_id: "alpaca".to_string(),
            symbol: sym.to_string(),
            broker_symbol: sym.to_string(),
            asset_class: ac,
            side,
            order_type: OrderType::Limit,
            order_class: OrderClass::Simple,
            time_in_force: TimeInForce::Day,
            qty: Some(FixedDecimal::from_i64(qty).unwrap()),
            notional: None,
            filled_qty: FixedDecimal::ZERO,
            filled_avg_price: None,
            limit_price: limit.map(|v| FixedDecimal::from_i64(v).unwrap()),
            stop_price: None,
            extended_hours: false,
            status: crate::OrderStatus::New,
            raw_status: "new".to_string(),
            position_intent: intent,
            submitted_at_utc: None,
            filled_at_utc: None,
            parent_order_id: parent.map(str::to_string),
            legs: Vec::new(),
        };

        // 1. Resting SELL_TO_OPEN short call encumbers the 100 long AAPL shares against both a
        //    second resting short call and selling the underlying equity (unless excluded on replace).
        let call_a = "AAPL270115C00200000";
        let call_b = "AAPL270115C00210000";
        let resting_call = make_ord(
            "ord-call-1",
            call_a,
            AssetClass::UsOption,
            OrderSide::Sell,
            1,
            Some(5),
            Some(PositionIntent::SellToOpen),
            None,
        );
        let mut acct = sample_account(ExecutionEnvironment::Paper);
        acct.equity = FixedDecimal::from_i64(50_000).unwrap();
        acct.last_equity = Some(FixedDecimal::from_i64(50_000).unwrap());
        acct.cash = FixedDecimal::from_i64(30_000).unwrap();
        acct.buying_power = FixedDecimal::from_i64(30_000).unwrap();
        acct.non_marginable_buying_power = Some(FixedDecimal::from_i64(30_000).unwrap());
        let positions = vec![make_pos("AAPL", AssetClass::UsEquity, 100, 200, 20_000)];
        let ctx = PolicyContext {
            config: RiskPolicyConfig {
                require_bracket_on_entry: false,
                allow_options: true,
                allow_naked_short_calls: false,
                max_single_position_pct: FixedDecimal::ONE,
                max_order_notional: FixedDecimal::from_i64(50_000).unwrap(),
                ..Default::default()
            },
            live_locks: LiveSafetyLocks::default(),
            plugin_environment: ExecutionEnvironment::Paper,
            kill_switch: KillSwitchState::default(),
            account: acct,
            positions: positions.clone(),
            asset: None,
            daily_pnl: FixedDecimal::ZERO,
            orders_submitted_today: 0,
            reference_price: None,
            market_clock: None,
            open_orders: vec![resting_call],
            exclude_order_id: None,
            wash_sale_cooldowns: Vec::new(),
        };
        let mut second_call = base_order(call_b, OrderSide::Sell, "1");
        second_call.asset_class = Some(AssetClass::UsOption);
        second_call.limit_price = Some(FixedDecimal::from_i64(4).unwrap());
        second_call.position_intent = Some(PositionIntent::SellToOpen);
        let d_second = evaluate_pre_trade_policy(&second_call, &ctx);
        assert!(!d_second.allowed);
        assert!(d_second
            .rejection_reasons
            .iter()
            .any(|r| r.contains("uncovered short call")));

        let mut sell_eq = base_order("AAPL", OrderSide::Sell, "50");
        sell_eq.limit_price = Some(FixedDecimal::from_i64(200).unwrap());
        let d_eq = evaluate_pre_trade_policy(&sell_eq, &ctx);
        assert!(!d_eq.allowed);
        assert!(d_eq
            .rejection_reasons
            .iter()
            .any(|r| r.contains("encumbered")));

        let mut replace_ctx = ctx;
        replace_ctx.exclude_order_id = Some("ord-call-1".to_string());
        let d_replace = evaluate_pre_trade_policy(&second_call, &replace_ctx);
        assert!(
            d_replace.allowed,
            "unexpected rejection: {:?}",
            d_replace.rejection_reasons
        );

        // 2. Zero-marked nonzero position fails closed.
        let zero_pos = vec![make_pos("AAPL", AssetClass::UsEquity, 10, 0, 0)];
        assert!(compute_current_invested_usd(&zero_pos, &[], None).is_err());

        // 3. Deep-ITM uncovered short call uses max(strike * uncovered, abs_mv) for positions and
        //    max(strike * uncovered, prem) for pending orders; unpriced pending uncovered call fails closed.
        let deep_itm_pos = vec![make_pos(
            "AAPL270115C00100000",
            AssetClass::UsOption,
            -1,
            150,
            -15_000,
        )];
        assert_eq!(
            compute_current_invested_usd(&deep_itm_pos, &[], None).unwrap(),
            FixedDecimal::from_i64(15_000).unwrap()
        );
        let deep_itm_ord = make_ord(
            "ord-itm",
            "AAPL270115C00100000",
            AssetClass::UsOption,
            OrderSide::Sell,
            1,
            Some(140),
            Some(PositionIntent::SellToOpen),
            None,
        );
        assert_eq!(
            compute_current_invested_usd(&[], &[deep_itm_ord], None).unwrap(),
            FixedDecimal::from_i64(14_000).unwrap()
        );
        let unpriced_call_ord = make_ord(
            "ord-mkt-call",
            "AAPL270115C00100000",
            AssetClass::UsOption,
            OrderSide::Sell,
            1,
            None,
            Some(PositionIntent::SellToOpen),
            None,
        );
        assert!(compute_current_invested_usd(&[], &[unpriced_call_ord], None).is_err());

        // 4. Two independent SELL_TO_CLOSE orders exceeding held qty count excess as opening; paired
        //    OCO exit legs sharing parent_order_id do not double-consume held shares.
        let held_10 = vec![make_pos("AAPL", AssetClass::UsEquity, 10, 100, 1_000)];
        let dup_sells = vec![
            make_ord(
                "s1",
                "AAPL",
                AssetClass::UsEquity,
                OrderSide::Sell,
                10,
                Some(100),
                Some(PositionIntent::SellToClose),
                None,
            ),
            make_ord(
                "s2",
                "AAPL",
                AssetClass::UsEquity,
                OrderSide::Sell,
                10,
                Some(100),
                Some(PositionIntent::SellToClose),
                None,
            ),
        ];
        assert_eq!(
            compute_current_invested_usd(&held_10, &dup_sells, None).unwrap(),
            FixedDecimal::from_i64(2_000).unwrap()
        );
        let oco_sells = vec![
            make_ord(
                "tp",
                "AAPL",
                AssetClass::UsEquity,
                OrderSide::Sell,
                10,
                Some(120),
                Some(PositionIntent::SellToClose),
                Some("parent-1"),
            ),
            make_ord(
                "sl",
                "AAPL",
                AssetClass::UsEquity,
                OrderSide::Sell,
                10,
                Some(90),
                Some(PositionIntent::SellToClose),
                Some("parent-1"),
            ),
        ];
        assert_eq!(
            compute_current_invested_usd(&held_10, &oco_sells, None).unwrap(),
            FixedDecimal::from_i64(1_000).unwrap()
        );

        // 5. Unpriced Market/TrailingStop explicit closing orders (e.g. stale position qty or
        //    already snapped to zero) never wedge unrelated orders on target_invested_cap_usd,
        //    while unpriced Limit closing orders, unpriced Crypto orders, and unpriced opening orders
        //    remain strictly rejected (and uncovered short-call Market closing overshoot floors at strike).
        let mut unpriced_sell_close_overshoot = make_ord(
            "close-mkt-1",
            "AAPL",
            AssetClass::UsEquity,
            OrderSide::Sell,
            11,
            None,
            Some(PositionIntent::SellToClose),
            None,
        );
        unpriced_sell_close_overshoot.order_type = OrderType::Market;
        assert_eq!(
            compute_current_invested_usd(
                &held_10,
                std::slice::from_ref(&unpriced_sell_close_overshoot),
                None
            )
            .unwrap(),
            FixedDecimal::from_i64(1_100).unwrap()
        );
        // Market-value fallback when current_price is zero uses abs(market_value) / (abs(qty) * mult).
        let zero_px_with_mv = vec![Position {
            symbol: "AAPL".to_string(),
            broker_symbol: "AAPL".to_string(),
            asset_class: AssetClass::UsEquity,
            qty: FixedDecimal::from_i64(10).unwrap(),
            avg_entry_price: FixedDecimal::from_i64(100).unwrap(),
            current_price: FixedDecimal::ZERO,
            market_value: FixedDecimal::from_i64(1_000).unwrap(),
            unrealized_pl: FixedDecimal::ZERO,
            cost_basis: None,
        }];
        assert_eq!(
            compute_current_invested_usd(
                &zero_px_with_mv,
                std::slice::from_ref(&unpriced_sell_close_overshoot),
                None
            )
            .unwrap(),
            FixedDecimal::from_i64(1_100).unwrap()
        );
        assert_eq!(
            compute_current_invested_usd(&[], &[unpriced_sell_close_overshoot], None).unwrap(),
            FixedDecimal::ZERO
        );
        let mut unpriced_buy_close = make_ord(
            "close-mkt-short",
            "MSFT",
            AssetClass::UsEquity,
            OrderSide::Buy,
            5,
            None,
            Some(PositionIntent::BuyToClose),
            None,
        );
        unpriced_buy_close.order_type = OrderType::TrailingStop;
        assert_eq!(
            compute_current_invested_usd(&[], &[unpriced_buy_close], None).unwrap(),
            FixedDecimal::ZERO
        );
        let unpriced_limit_close = make_ord(
            "close-lmt-unpriced",
            "MSFT",
            AssetClass::UsEquity,
            OrderSide::Buy,
            5,
            None,
            Some(PositionIntent::BuyToClose),
            None,
        );
        assert!(compute_current_invested_usd(&[], &[unpriced_limit_close], None).is_err());

        let mut unpriced_call_close_overshoot = make_ord(
            "close-mkt-call",
            "AAPL270115C00100000",
            AssetClass::UsOption,
            OrderSide::Sell,
            1,
            None,
            Some(PositionIntent::SellToClose),
            None,
        );
        unpriced_call_close_overshoot.order_type = OrderType::Market;
        assert_eq!(
            compute_current_invested_usd(&[], &[unpriced_call_close_overshoot], None).unwrap(),
            FixedDecimal::from_i64(10_000).unwrap()
        );

        let mut unpriced_open_buy = make_ord(
            "open-mkt-buy",
            "MSFT",
            AssetClass::UsEquity,
            OrderSide::Buy,
            5,
            None,
            Some(PositionIntent::BuyToOpen),
            None,
        );
        unpriced_open_buy.order_type = OrderType::Market;
        assert!(compute_current_invested_usd(&[], &[unpriced_open_buy], None).is_err());
    }

    #[test]
    fn equity_buy_to_close_rejects_overbuy_and_unpriced_notional() {
        let short_pos = vec![Position {
            symbol: "AAPL".to_string(),
            broker_symbol: "AAPL".to_string(),
            asset_class: AssetClass::UsEquity,
            qty: FixedDecimal::from_i64(-5).unwrap(),
            avg_entry_price: FixedDecimal::from_i64(100).unwrap(),
            current_price: FixedDecimal::from_i64(100).unwrap(),
            market_value: FixedDecimal::from_i64(-500).unwrap(),
            unrealized_pl: FixedDecimal::ZERO,
            cost_basis: None,
        }];
        let mut ctx = PolicyContext {
            config: RiskPolicyConfig::default(),
            live_locks: LiveSafetyLocks::default(),
            plugin_environment: ExecutionEnvironment::Paper,
            kill_switch: KillSwitchState::default(),
            account: sample_account(ExecutionEnvironment::Paper),
            positions: short_pos,
            asset: None,
            daily_pnl: FixedDecimal::ZERO,
            orders_submitted_today: 0,
            reference_price: Some(FixedDecimal::from_i64(100).unwrap()),
            market_clock: None,
            open_orders: Vec::new(),
            exclude_order_id: None,
            wash_sale_cooldowns: Vec::new(),
        };

        let mut close_exact = base_order("AAPL", OrderSide::Buy, "5");
        close_exact.limit_price = Some(FixedDecimal::from_i64(100).unwrap());
        close_exact.position_intent = Some(PositionIntent::BuyToClose);
        let d_exact = evaluate_pre_trade_policy(&close_exact, &ctx);
        assert!(
            d_exact.allowed,
            "unexpected rejection: {:?}",
            d_exact.rejection_reasons
        );

        let mut close_over = base_order("AAPL", OrderSide::Buy, "6");
        close_over.limit_price = Some(FixedDecimal::from_i64(100).unwrap());
        close_over.position_intent = Some(PositionIntent::BuyToClose);
        let d_over = evaluate_pre_trade_policy(&close_over, &ctx);
        assert!(!d_over.allowed);
        assert!(d_over
            .rejection_reasons
            .iter()
            .any(|r| r.contains("buy_to_close qty")));

        ctx.positions.clear();
        let d_flat = evaluate_pre_trade_policy(&close_exact, &ctx);
        assert!(!d_flat.allowed);
        assert!(d_flat
            .rejection_reasons
            .iter()
            .any(|r| r.contains("buy_to_close qty")));

        // Unpriced notional buy_to_close fails closed.
        ctx.reference_price = None;
        let mut notional_close = base_order("AAPL", OrderSide::Buy, "1");
        notional_close.qty = None;
        notional_close.notional = Some(FixedDecimal::from_i64(200).unwrap());
        notional_close.order_type = OrderType::Market;
        notional_close.position_intent = Some(PositionIntent::BuyToClose);
        let d_unpriced = evaluate_pre_trade_policy(&notional_close, &ctx);
        assert!(!d_unpriced.allowed);
        assert!(d_unpriced
            .rejection_reasons
            .iter()
            .any(|r| r.contains("notional")));
    }

    #[test]
    fn collect_opposite_side_filled_qty_dedupes_duplicate_nested_leg_ids() {
        let mut tp_child_dup = Order {
            id: "tp-1".to_string(),
            client_order_id: "cid-tp-1-dup".to_string(),
            plugin_id: "alpaca".to_string(),
            symbol: "AAPL".to_string(),
            broker_symbol: "AAPL".to_string(),
            asset_class: AssetClass::UsEquity,
            side: OrderSide::Sell,
            order_type: OrderType::Limit,
            order_class: OrderClass::Bracket,
            time_in_force: TimeInForce::Gtc,
            qty: Some(FixedDecimal::from_i64(4).unwrap()),
            notional: None,
            filled_qty: FixedDecimal::from_i64(4).unwrap(),
            filled_avg_price: Some(FixedDecimal::from_i64(160).unwrap()),
            limit_price: Some(FixedDecimal::from_i64(160).unwrap()),
            stop_price: None,
            extended_hours: false,
            status: OrderStatus::Filled,
            raw_status: "filled".to_string(),
            position_intent: None,
            submitted_at_utc: None,
            filled_at_utc: None,
            parent_order_id: Some("brk-entry".to_string()),
            legs: Vec::new(),
        };
        tp_child_dup.legs.push(Order {
            id: "tp-1".to_string(),
            client_order_id: "cid-tp-1-nested-dup".to_string(),
            ..tp_child_dup.clone()
        });
        let tp_sibling_dup = Order {
            id: "  tp-1 ".to_string(),
            client_order_id: "cid-tp-1-sib-dup".to_string(),
            legs: Vec::new(),
            ..tp_child_dup.clone()
        };
        let sl_held = Order {
            id: "sl-1".to_string(),
            client_order_id: "cid-sl-1".to_string(),
            order_type: OrderType::Stop,
            qty: Some(FixedDecimal::from_i64(12).unwrap()),
            filled_qty: FixedDecimal::ZERO,
            filled_avg_price: None,
            limit_price: None,
            stop_price: Some(FixedDecimal::from_i64(140).unwrap()),
            status: OrderStatus::New,
            raw_status: "held".to_string(),
            legs: Vec::new(),
            ..tp_child_dup.clone()
        };
        let entry = Order {
            id: "brk-entry".to_string(),
            client_order_id: "cid-brk-entry".to_string(),
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            order_class: OrderClass::Bracket,
            qty: Some(FixedDecimal::from_i64(12).unwrap()),
            filled_qty: FixedDecimal::from_i64(10).unwrap(),
            filled_avg_price: Some(FixedDecimal::from_i64(150).unwrap()),
            limit_price: Some(FixedDecimal::from_i64(150).unwrap()),
            stop_price: None,
            status: OrderStatus::PartiallyFilled,
            raw_status: "partially_filled".to_string(),
            parent_order_id: None,
            legs: vec![tp_child_dup, tp_sibling_dup, sl_held.clone()],
            ..sl_held
        };

        let mut seen = std::collections::BTreeSet::new();
        seen.insert(entry.id.trim());
        assert_eq!(
            collect_opposite_side_filled_qty(&entry.legs, entry.side, &mut seen),
            FixedDecimal::from_i64(4).unwrap()
        );

        // 6 remaining shares (10 bought - 4 sold on tp-1); `sl-1` is capped at 10 - 4 = 6 (NOT 10 - 8 = 2).
        let pos = vec![Position {
            symbol: "AAPL".to_string(),
            broker_symbol: "AAPL".to_string(),
            asset_class: AssetClass::UsEquity,
            qty: FixedDecimal::from_i64(6).unwrap(),
            avg_entry_price: FixedDecimal::from_i64(150).unwrap(),
            current_price: FixedDecimal::from_i64(150).unwrap(),
            market_value: FixedDecimal::from_i64(900).unwrap(),
            unrealized_pl: FixedDecimal::ZERO,
            cost_basis: None,
        }];
        let mut ctx = PolicyContext {
            config: RiskPolicyConfig {
                max_order_notional: FixedDecimal::from_i64(50_000).unwrap(),
                max_single_position_pct: FixedDecimal::ONE,
                ..RiskPolicyConfig::default()
            },
            live_locks: LiveSafetyLocks::default(),
            plugin_environment: ExecutionEnvironment::Paper,
            kill_switch: KillSwitchState::default(),
            account: sample_account(ExecutionEnvironment::Paper),
            positions: pos,
            asset: None,
            daily_pnl: FixedDecimal::ZERO,
            orders_submitted_today: 0,
            reference_price: Some(FixedDecimal::from_i64(155).unwrap()),
            market_clock: None,
            open_orders: vec![entry],
            exclude_order_id: None,
            wash_sale_cooldowns: Vec::new(),
        };
        let mut sell_one = base_order("AAPL", OrderSide::Sell, "1");
        sell_one.limit_price = Some(FixedDecimal::from_i64(155).unwrap());
        sell_one.position_intent = Some(PositionIntent::SellToClose);
        let d_blocked = evaluate_pre_trade_policy(&sell_one, &ctx);
        assert!(!d_blocked.allowed);
        assert!(d_blocked
            .rejection_reasons
            .iter()
            .any(|r| r.contains("closing_oversell_prevention")));

        ctx.exclude_order_id = Some("sl-1".to_string());
        let mut replace_sl_six = base_order("AAPL", OrderSide::Sell, "6");
        replace_sl_six.limit_price = Some(FixedDecimal::from_i64(155).unwrap());
        replace_sl_six.position_intent = Some(PositionIntent::SellToClose);
        assert!(evaluate_pre_trade_policy(&replace_sl_six, &ctx).allowed);
    }

    #[test]
    fn oco_group_id_three_level_nested_chain_keeps_group_together_without_merging_siblings() {
        let make_oco =
            |id: &str, parent_order_id: Option<&str>, qty: i64, raw_status: &str| Order {
                id: id.to_string(),
                client_order_id: format!("cid-{id}"),
                plugin_id: "alpaca".to_string(),
                symbol: "AAPL".to_string(),
                broker_symbol: "AAPL".to_string(),
                asset_class: AssetClass::UsEquity,
                side: OrderSide::Sell,
                order_type: OrderType::Limit,
                order_class: OrderClass::Oco,
                time_in_force: TimeInForce::Gtc,
                qty: Some(FixedDecimal::from_i64(qty).unwrap()),
                notional: None,
                filled_qty: FixedDecimal::ZERO,
                filled_avg_price: None,
                limit_price: Some(FixedDecimal::from_i64(170).unwrap()),
                stop_price: None,
                extended_hours: false,
                status: OrderStatus::New,
                raw_status: raw_status.to_string(),
                position_intent: None,
                submitted_at_utc: None,
                filled_at_utc: None,
                parent_order_id: parent_order_id.map(str::to_string),
                legs: Vec::new(),
            };

        // 3-level nested chain: grandparent("gp") -> parent("p", parent="gp") -> grandchild("gc", parent="p").
        let gc = make_oco("gc", Some("p"), 10, "held");
        let mut p = make_oco("p", Some("gp"), 10, "held");
        p.legs.push(gc.clone());
        let mut gp = make_oco("gp", None, 10, "new");
        gp.legs.push(p.clone());

        assert_eq!(oco_group_id_with_inherited(&gp, None), Some("gp"));
        assert_eq!(oco_group_id_with_inherited(&p, Some("gp")), Some("gp"));
        assert_eq!(oco_group_id_with_inherited(&gc, Some("gp")), Some("gp"));

        let pos = vec![Position {
            symbol: "AAPL".to_string(),
            broker_symbol: "AAPL".to_string(),
            asset_class: AssetClass::UsEquity,
            qty: FixedDecimal::from_i64(10).unwrap(),
            avg_entry_price: FixedDecimal::from_i64(150).unwrap(),
            current_price: FixedDecimal::from_i64(150).unwrap(),
            market_value: FixedDecimal::from_i64(1500).unwrap(),
            unrealized_pl: FixedDecimal::ZERO,
            cost_basis: None,
        }];
        assert_eq!(
            compute_current_invested_usd(&pos, std::slice::from_ref(&gp), None).unwrap(),
            FixedDecimal::from_i64(1500).unwrap()
        );

        let mut ctx = PolicyContext {
            config: RiskPolicyConfig {
                max_order_notional: FixedDecimal::from_i64(50_000).unwrap(),
                max_single_position_pct: FixedDecimal::ONE,
                ..RiskPolicyConfig::default()
            },
            live_locks: LiveSafetyLocks::default(),
            plugin_environment: ExecutionEnvironment::Paper,
            kill_switch: KillSwitchState::default(),
            account: sample_account(ExecutionEnvironment::Paper),
            positions: pos.clone(),
            asset: None,
            daily_pnl: FixedDecimal::ZERO,
            orders_submitted_today: 0,
            reference_price: Some(FixedDecimal::from_i64(175).unwrap()),
            market_clock: None,
            open_orders: vec![gp],
            exclude_order_id: Some("gc".to_string()),
            wash_sale_cooldowns: Vec::new(),
        };
        let mut rep_gc = base_order("AAPL", OrderSide::Sell, "10");
        rep_gc.limit_price = Some(FixedDecimal::from_i64(175).unwrap());
        rep_gc.position_intent = Some(PositionIntent::SellToClose);
        assert!(evaluate_pre_trade_policy(&rep_gc, &ctx).allowed);

        // Two distinct sibling OCO pairs (`oco-a -> ca`, `oco-b -> cb`) stay distinct (6 + 6 = 12 > 10 held).
        let mut oco_a = make_oco("oco-a", None, 6, "new");
        oco_a.legs.push(make_oco("ca", Some("oco-a"), 6, "held"));
        let mut oco_b = make_oco("oco-b", None, 6, "new");
        oco_b.legs.push(make_oco("cb", Some("oco-b"), 6, "held"));
        ctx.open_orders = vec![oco_a, oco_b];
        ctx.exclude_order_id = Some("ca".to_string());
        let mut sell_five = base_order("AAPL", OrderSide::Sell, "5");
        sell_five.limit_price = Some(FixedDecimal::from_i64(175).unwrap());
        sell_five.position_intent = Some(PositionIntent::SellToClose);
        let d_distinct = evaluate_pre_trade_policy(&sell_five, &ctx);
        assert!(!d_distinct.allowed);
        assert!(d_distinct
            .rejection_reasons
            .iter()
            .any(|r| r.contains("closing_oversell_prevention")));
        // Replacing `ca` only frees `oco-a` (6 shares), leaving `oco-b` (6 shares) -> 4 unencumbered.
        let mut sell_four = base_order("AAPL", OrderSide::Sell, "4");
        sell_four.limit_price = Some(FixedDecimal::from_i64(175).unwrap());
        sell_four.position_intent = Some(PositionIntent::SellToClose);
        assert!(evaluate_pre_trade_policy(&sell_four, &ctx).allowed);
    }

    #[test]
    fn idempotency_ledger_reverse_lookup_recovers_client_order_id_by_broker_order_id() {
        let mut ledger = IdempotencyLedger::new(32);
        let ord = Order {
            id: "alpaca-ord-991".to_string(),
            client_order_id: "qv-ag_val-12345".to_string(),
            plugin_id: "alpaca".to_string(),
            symbol: "LYB".to_string(),
            broker_symbol: "LYB".to_string(),
            asset_class: AssetClass::UsEquity,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            order_class: OrderClass::Simple,
            time_in_force: TimeInForce::Day,
            qty: Some(FixedDecimal::from_i64(10).unwrap()),
            notional: None,
            filled_qty: FixedDecimal::from_i64(10).unwrap(),
            limit_price: Some(FixedDecimal::from_i64(80).unwrap()),
            stop_price: None,
            filled_avg_price: Some(FixedDecimal::from_i64(80).unwrap()),
            status: OrderStatus::Filled,
            raw_status: "filled".to_string(),
            position_intent: None,
            parent_order_id: None,
            legs: Vec::new(),
            submitted_at_utc: Some("2026-12-29T15:02:01Z".to_string()),
            filled_at_utc: Some("2026-12-29T15:02:10Z".to_string()),
            extended_hours: false,
        };
        ledger.record("alpaca", "qv-ag_val-12345", ord);
        assert_eq!(
            ledger.find_client_order_id("alpaca", "alpaca-ord-991").as_deref(),
            Some("qv-ag_val-12345")
        );
        assert_eq!(ledger.find_client_order_id("other", "alpaca-ord-991"), None);
        assert_eq!(ledger.find_client_order_id("alpaca", "unknown"), None);
    }
}
