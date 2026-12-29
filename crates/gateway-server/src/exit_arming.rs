//! Gateway-owned write-ahead exit-arming state machine & non-happy-path resilience engine.
//!
//! Responsibilities:
//! 1. **Write-ahead durability**: Persists [`GatewayPendingExitPlan`] to `vault_dir/pending_exit_plans.json`
//!    (`0600` atomic tempfile + `sync_all` rename) *before* forwarding simple opening orders
//!    (options, non-bracket brokers, or extended-hours entries carrying AI exit targets) to the broker.
//! 2. **Zero-hop exit arming**: The moment a fill or partial fill arrives (instant fill, Alpaca
//!    WebSocket `trade_updates`, or background poller), the gateway itself places or upsizes the
//!    resting `SELL` / `SELL_TO_CLOSE` exit order directly at the broker — even if `quant-agent`
//!    is restarting or offline.
//! 3. **Partial-fill upsizing**: Tracks `filled_qty` vs `exit_covered_qty`; places on first partial
//!    fill and `replace_order`-upsizes on subsequent fills, always clamped `<= live position_qty`.
//! 4. **Ambiguous-timeout idempotency**: Uses deterministic `client_order_id` (`exit_<tag>_v<rev>`)
//!    and probes `get_order_by_client_id` + open orders before retrying so timeouts never produce
//!    duplicate sell orders.
//! 5. **Transient 429/503 retry**: Keeps failed exit arms in `RetryPending` with bounded
//!    exponential backoff + jitter and emits a high-severity redacted alert once retry thresholds
//!    are reached.
//! 6. **Multi-day options `DAY` re-arming**: Persists active option `TargetExitPlan` across sessions;
//!    when a `DAY` `SELL_TO_CLOSE` limit expires at 16:00 ET and the position remains open when the
//!    next regular session opens (`clock.can_trade_options && clock.is_open`), automatically re-arms
//!    the resting `SELL_TO_CLOSE` `LIMIT` clamped to live broker `position_qty`.
//! 7. **Corrupt state quarantine**: If `pending_exit_plans.json` (or operational watcher files) is
//!    corrupted or truncated, atomically quarantines it to `<file>.corrupt.<YYYYMMDDTHHMMSSZ>`,
//!    emits a high-severity alert, and continues cleanly using broker truth without crash-looping
//!    or blindly market-dumping holdings.

use crate::fill_watcher::{detect_active_child_legs, find_order_recursive};
use crate::state::GatewayState;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use gateway_core::vault::{atomic_write_0600_file, read_non_symlink_file};
use gateway_core::{
    canonical_symbol_eq, canonicalize_symbol, is_occ_option_symbol, AssetClass, FixedDecimal,
    GatewayError, Order, OrderClass, OrderFillCallbackEvent, OrderFilter, OrderRequest, OrderSide,
    OrderStatus, OrderType, Position, PositionIntent, ReplaceOrderRequest, StopLossSpec,
    TakeProfitSpec, TimeInForce, TradeAlertKind,
};
use gateway_plugin_sdk::BrokerPlugin;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{debug, info, warn};
use uuid::Uuid;

pub const PENDING_EXIT_PLANS_FILE_NAME: &str = "pending_exit_plans.json";
pub const DEFAULT_EXIT_RETRY_BASE_MS: u64 = 2_000;
const MAX_EXIT_RETRY_BACKOFF_SECS: i64 = 60;
const EXIT_RETRY_ALERT_THRESHOLD: u32 = 3;
const SUBMITTING_ORPHAN_GRACE_SECS: i64 = 120;
const MAX_PERSISTED_PLANS: usize = 512;
pub const ZERO_POSITION_COMPLETE_GRACE_POLLS: u32 = 3;

/// Lifecycle state of a gateway-managed exit arming plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayExitPlanStatus {
    /// Write-ahead persisted before `plugin.submit_order`; awaiting broker acknowledgement.
    Submitting,
    /// Broker accepted entry order; waiting for first fill.
    AwaitingFill,
    /// Entry partially filled and a resting exit covers `exit_covered_qty`.
    PartiallyArmed,
    /// Resting exit order(s) active at broker (or awaiting next RTH open for multi-day option re-arm).
    Armed,
    /// Transient broker error (e.g. 429/503/timeout); scheduled for bounded exponential backoff retry.
    RetryPending,
    /// Position fully closed / exit filled.
    Completed,
    /// Entry order definitively rejected, canceled, or expired with zero fill.
    Canceled,
}

impl GatewayExitPlanStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Canceled)
    }
}

/// Durable write-ahead exit target plan owned by `quantvibe-trade-gateway`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayPendingExitPlan {
    pub plan_id: String,
    pub plugin_id: String,
    pub symbol: String,
    pub asset_class: AssetClass,
    pub entry_side: OrderSide,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_order_id: Option<String>,
    pub entry_client_order_id: String,
    /// Immutable key captured on creation so exit `client_order_id`s never shift once `entry_order_id` arrives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    pub entry_qty: FixedDecimal,
    pub filled_qty: FixedDecimal,
    pub exit_covered_qty: FixedDecimal,
    /// Cumulative filled quantity already accounted for per terminal exit order ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub exited_order_filled_qty: BTreeMap<String, FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub take_profit_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_loss_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_loss_limit_price: Option<FixedDecimal>,
    #[serde(default)]
    pub exit_revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_exit_order_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub armed_exit_order_ids: Vec<String>,
    pub status: GatewayExitPlanStatus,
    #[serde(default)]
    pub retry_count: u32,
    #[serde(default)]
    pub zero_position_polls: u32,
    #[serde(default)]
    pub position_seen_live: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_retry_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub alerted_retry_failure: bool,
    #[serde(default)]
    pub software_stop_triggered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_stop_reprice_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_stop_replace_cid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_resize_replace_cid: Option<String>,
    pub created_at_utc: String,
    pub updated_at_utc: String,
}

impl GatewayPendingExitPlan {
    /// Construct a new write-ahead plan from a validated simple opening [`OrderRequest`].
    pub fn new_write_ahead(plugin_id: &str, req: &OrderRequest) -> Option<Self> {
        if req.take_profit.is_none() && req.stop_loss.is_none() {
            return None;
        }
        let symbol = canonicalize_symbol(&req.symbol);
        let asset_class = req.asset_class.clone().unwrap_or_else(|| {
            if is_occ_option_symbol(&symbol) {
                AssetClass::UsOption
            } else {
                AssetClass::UsEquity
            }
        });
        let now = Utc::now().to_rfc3339();
        let plan_id = format!("exitplan-{}", Uuid::new_v4());
        let trimmed_cid = req.client_order_id.trim();
        let stable_key = if !trimmed_cid.is_empty() {
            trimmed_cid.to_string()
        } else {
            plan_id.clone()
        };
        Some(Self {
            plan_id,
            plugin_id: plugin_id.to_string(),
            symbol,
            asset_class,
            entry_side: req.side,
            entry_order_id: None,
            entry_client_order_id: req.client_order_id.clone(),
            idempotency_key: Some(stable_key),
            entry_qty: req.qty.unwrap_or(FixedDecimal::ZERO),
            filled_qty: FixedDecimal::ZERO,
            exit_covered_qty: FixedDecimal::ZERO,
            exited_order_filled_qty: BTreeMap::new(),
            take_profit_price: req.take_profit.as_ref().map(|tp| tp.limit_price),
            stop_loss_price: req.stop_loss.as_ref().map(|sl| sl.stop_price),
            stop_loss_limit_price: req.stop_loss.as_ref().and_then(|sl| sl.limit_price),
            exit_revision: 1,
            primary_exit_order_id: None,
            armed_exit_order_ids: Vec::new(),
            status: GatewayExitPlanStatus::Submitting,
            retry_count: 0,
            zero_position_polls: 0,
            position_seen_live: false,
            next_retry_at_utc: None,
            last_error: None,
            alerted_retry_failure: false,
            software_stop_triggered: false,
            last_stop_reprice_at_utc: None,
            pending_stop_replace_cid: None,
            pending_resize_replace_cid: None,
            created_at_utc: now.clone(),
            updated_at_utc: now,
        })
    }

    /// Stable key identifying the entry order for deterministic exit `client_order_id` generation.
    /// New plans capture a permanent key. Older plans used the broker order ID first.
    pub fn idempotency_key(&self) -> &str {
        if let Some(key) = self
            .idempotency_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return key;
        }
        if let Some(oid) = self
            .entry_order_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return oid;
        }
        let cid = self.entry_client_order_id.trim();
        if !cid.is_empty() {
            return cid;
        }
        self.plan_id.as_str()
    }
}

/// Atomically quarantine a corrupted or truncated local state file to
/// `<file>.corrupt.<YYYYMMDDTHHMMSSZ>` so the process recovers cleanly without crash-looping.
pub fn quarantine_corrupt_file(path: &Path) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let parent = path.parent()?;
    let base_name = path.file_name()?.to_string_lossy();
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let mut candidate = parent.join(format!("{base_name}.corrupt.{ts}"));
    let mut suffix = 1u32;
    while candidate.exists() {
        candidate = parent.join(format!("{base_name}.corrupt.{ts}.{suffix}"));
        suffix = suffix.saturating_add(1);
    }
    match fs::rename(path, &candidate) {
        Ok(()) => {
            warn!(
                original = %path.display(),
                quarantined = %candidate.display(),
                "quarantined corrupt local gateway state file"
            );
            Some(candidate)
        }
        Err(e) => {
            warn!(
                original = %path.display(),
                error = %e,
                "failed quarantining corrupt local gateway state file"
            );
            None
        }
    }
}

/// Deterministic, broker-safe (`<= 48` ASCII chars) `client_order_id` for gateway-armed exits.
///
/// Format: `exit_<leg>_<16-hex-sha256>_v<rev>` (e.g. `exit_tp_a1b2c3d4e5f60718_v1`).
/// Stays identical across timeout retries (same `revision`) so `get_order_by_client_id` adopts
/// already-accepted orders cleanly with zero duplicate sells.
pub fn deterministic_gateway_exit_client_order_id(
    entry_key: &str,
    leg_tag: &str,
    revision: u32,
) -> String {
    let clean_leg: String = leg_tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(6)
        .collect::<String>()
        .to_ascii_lowercase();
    let leg = if clean_leg.is_empty() {
        "tp".to_string()
    } else {
        clean_leg
    };
    let mut hasher = Sha256::new();
    hasher.update(entry_key.trim().as_bytes());
    hasher.update(b":");
    hasher.update(leg.as_bytes());
    hasher.update(b":");
    hasher.update(revision.to_string().as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("exit_{leg}_{}_v{revision}", &digest[..16])
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedExitPlans {
    plans: Vec<GatewayPendingExitPlan>,
}

/// Durable `0600` atomic store for [`GatewayPendingExitPlan`]s.
#[derive(Debug)]
pub struct GatewayExitPlanStore {
    path: PathBuf,
    plans: BTreeMap<String, GatewayPendingExitPlan>,
}

impl GatewayExitPlanStore {
    /// Load persisted exit plans, atomically quarantining corrupted/truncated JSON instead of
    /// crash-looping. Returns `(store, Some(quarantined_path))` when corruption was quarantined.
    pub fn open_or_quarantine(vault_dir: &Path) -> (Self, Option<PathBuf>) {
        let path = vault_dir.join(PENDING_EXIT_PLANS_FILE_NAME);
        let mut plans = BTreeMap::new();
        let mut quarantined = None;

        match read_non_symlink_file(&path, "pending exit plans file") {
            Ok(Some(raw)) => match serde_json::from_str::<PersistedExitPlans>(&raw) {
                Ok(parsed) => {
                    for p in parsed.plans {
                        if !p.plan_id.trim().is_empty() {
                            plans.insert(p.plan_id.clone(), p);
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        path = %path.display(),
                        error = %e,
                        "corrupt pending_exit_plans.json detected; quarantining and starting clean"
                    );
                    quarantined = quarantine_corrupt_file(&path);
                }
            },
            Ok(None) => {}
            Err(e) => {
                warn!(
                    path = %path.display(),
                    error = %e,
                    "unreadable pending_exit_plans.json detected; attempting quarantine"
                );
                quarantined = quarantine_corrupt_file(&path);
            }
        }

        (Self { path, plans }, quarantined)
    }

    pub fn upsert(&mut self, mut plan: GatewayPendingExitPlan) -> Result<(), GatewayError> {
        plan.updated_at_utc = Utc::now().to_rfc3339();
        let mut next = self.plans.clone();
        next.insert(plan.plan_id.clone(), plan);
        Self::prune_old_terminal_map(&mut next);
        self.persist_map(&next)?;
        self.plans = next;
        Ok(())
    }

    pub fn get(&self, plan_id: &str) -> Option<GatewayPendingExitPlan> {
        self.plans.get(plan_id).cloned()
    }

    pub fn find_by_entry(
        &self,
        plugin_id: &str,
        order_id: &str,
        client_order_id: &str,
    ) -> Option<GatewayPendingExitPlan> {
        let oid = order_id.trim();
        let cid = client_order_id.trim();
        self.plans
            .values()
            .find(|p| {
                p.plugin_id == plugin_id
                    && ((!oid.is_empty() && p.entry_order_id.as_deref() == Some(oid))
                        || (!cid.is_empty() && p.entry_client_order_id == cid))
            })
            .cloned()
    }

    /// Reverse lookup of persisted entry `client_order_id` by broker `order_id`.
    pub fn client_order_id_for_order(&self, plugin_id: &str, order_id: &str) -> Option<String> {
        let oid = order_id.trim();
        if oid.is_empty() {
            return None;
        }
        self.plans
            .values()
            .find(|p| p.plugin_id == plugin_id && p.entry_order_id.as_deref() == Some(oid))
            .map(|p| p.entry_client_order_id.trim().to_string())
            .filter(|cid| !cid.is_empty())
    }

    pub fn list_all(&self) -> Vec<GatewayPendingExitPlan> {
        let mut out: Vec<_> = self.plans.values().cloned().collect();
        out.sort_by(|a, b| b.created_at_utc.cmp(&a.created_at_utc));
        out
    }

    pub fn list_active_for_plugin(&self, plugin_id: &str) -> Vec<GatewayPendingExitPlan> {
        self.plans
            .values()
            .filter(|p| p.plugin_id == plugin_id && !p.status.is_terminal())
            .cloned()
            .collect()
    }

    /// Update any tracked exit plan when the AI/operator explicitly replaces a resting exit order
    /// (`PATCH /v1/orders/{id}`), preserving the updated broker order ID and updated target price
    /// so overnight option re-arming uses the latest AI target.
    pub fn on_exit_order_replaced(
        &mut self,
        old_order_id: &str,
        replaced: &Order,
    ) -> Result<(), GatewayError> {
        let mut next = self.plans.clone();
        let mut changed = false;
        let now = Utc::now().to_rfc3339();
        for plan in next.values_mut() {
            if plan.status.is_terminal() {
                continue;
            }
            let matches = plan.primary_exit_order_id.as_deref() == Some(old_order_id)
                || plan
                    .armed_exit_order_ids
                    .iter()
                    .any(|id| id == old_order_id);
            if matches {
                if plan.primary_exit_order_id.as_deref() == Some(old_order_id) {
                    plan.primary_exit_order_id = Some(replaced.id.clone());
                }
                plan.pending_stop_replace_cid = None;
                plan.pending_resize_replace_cid = None;
                for id in &mut plan.armed_exit_order_ids {
                    if id == old_order_id {
                        *id = replaced.id.clone();
                    }
                }
                if !plan.armed_exit_order_ids.contains(&replaced.id) {
                    plan.armed_exit_order_ids.push(replaced.id.clone());
                }
                if let Some(lp) = replaced.limit_price {
                    if matches!(replaced.order_type, OrderType::Limit) {
                        if plan.software_stop_triggered {
                            if plan.stop_loss_limit_price.is_some() {
                                plan.stop_loss_limit_price = Some(lp);
                            }
                        } else {
                            plan.take_profit_price = Some(lp);
                        }
                    } else if matches!(replaced.order_type, OrderType::StopLimit) {
                        plan.stop_loss_limit_price = Some(lp);
                    }
                }
                if let Some(sp) = replaced.stop_price {
                    plan.stop_loss_price = Some(sp);
                }
                if let Some(q) = replaced.qty {
                    plan.exit_covered_qty = q;
                }
                plan.updated_at_utc = now.clone();
                changed = true;
            }
        }
        if changed {
            self.persist_map(&next)?;
            self.plans = next;
        }
        Ok(())
    }

    /// Disarm a tracked exit plan when the AI/operator explicitly cancels its resting exit order
    /// (`DELETE /v1/orders/{id}`), preventing the background watcher from racing cancel-before-close.
    pub fn on_exit_order_explicitly_canceled(
        &mut self,
        order_id: &str,
    ) -> Result<(), GatewayError> {
        let mut next = self.plans.clone();
        let mut changed = false;
        let now = Utc::now().to_rfc3339();
        for plan in next.values_mut() {
            if plan.status.is_terminal() {
                continue;
            }
            let matches = plan.primary_exit_order_id.as_deref() == Some(order_id)
                || plan.armed_exit_order_ids.iter().any(|id| id == order_id);
            if matches {
                plan.status = GatewayExitPlanStatus::Canceled;
                plan.pending_stop_replace_cid = None;
                plan.pending_resize_replace_cid = None;
                plan.last_error = Some(format!(
                    "resting exit order {order_id} explicitly canceled by caller"
                ));
                plan.updated_at_utc = now.clone();
                changed = true;
            }
        }
        if changed {
            self.persist_map(&next)?;
            self.plans = next;
        }
        Ok(())
    }

    fn prune_old_terminal_map(plans: &mut BTreeMap<String, GatewayPendingExitPlan>) {
        if plans.len() <= MAX_PERSISTED_PLANS {
            return;
        }
        let mut terminal_ids: Vec<(String, String)> = plans
            .values()
            .filter(|p| p.status.is_terminal())
            .map(|p| (p.updated_at_utc.clone(), p.plan_id.clone()))
            .collect();
        terminal_ids.sort();
        let remove_count = plans.len().saturating_sub(MAX_PERSISTED_PLANS);
        for (_, pid) in terminal_ids.into_iter().take(remove_count) {
            plans.remove(&pid);
        }
    }

    fn persist_map(
        &self,
        plans: &BTreeMap<String, GatewayPendingExitPlan>,
    ) -> Result<(), GatewayError> {
        let payload = PersistedExitPlans {
            plans: plans.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec_pretty(&payload).map_err(|e| {
            GatewayError::Vault(format!("failed serializing pending_exit_plans: {e}"))
        })?;
        atomic_write_0600_file(&self.path, &bytes)
    }
}

async fn upsert_plan_logged(state: &GatewayState, plan: GatewayPendingExitPlan, context: &str) {
    let plan_id = plan.plan_id.clone();
    if let Err(err) = state.exit_plans.lock().await.upsert(plan) {
        warn!(
            plan_id = %plan_id,
            context = context,
            error = %err,
            "failed persisting gateway pending exit plan"
        );
    }
}

fn exit_side_for_entry(entry_side: OrderSide) -> OrderSide {
    match entry_side {
        OrderSide::Buy => OrderSide::Sell,
        OrderSide::Sell => OrderSide::Buy,
    }
}

fn exit_position_intent(exit_side: OrderSide) -> PositionIntent {
    match exit_side {
        OrderSide::Sell => PositionIntent::SellToClose,
        OrderSide::Buy => PositionIntent::BuyToClose,
    }
}

fn live_position_for_side<'a>(
    positions: &'a [Position],
    symbol: &str,
    entry_side: OrderSide,
) -> Option<&'a Position> {
    positions.iter().find(|p| {
        canonical_symbol_eq(&p.symbol, symbol)
            && match entry_side {
                OrderSide::Buy => p.qty.is_positive(),
                OrderSide::Sell => p.qty.is_negative(),
            }
    })
}

fn live_abs_qty_for_side(
    positions: &[Position],
    symbol: &str,
    entry_side: OrderSide,
) -> FixedDecimal {
    live_position_for_side(positions, symbol, entry_side)
        .and_then(|p| p.qty.abs().ok())
        .unwrap_or(FixedDecimal::ZERO)
}

fn floor_option_qty(asset_class: &AssetClass, qty: FixedDecimal) -> FixedDecimal {
    if *asset_class == AssetClass::UsOption && !qty.is_whole_integer() {
        let whole = qty.to_f64().floor().max(0.0) as i64;
        FixedDecimal::from_i64(whole).unwrap_or(FixedDecimal::ZERO)
    } else {
        qty.max_val(FixedDecimal::ZERO)
    }
}

fn record_exit_fill(plan: &mut GatewayPendingExitPlan, order_id: &str, filled_qty: FixedDecimal) {
    let clean = order_id.trim();
    if clean.is_empty() || !filled_qty.is_positive() {
        return;
    }
    let entry = plan
        .exited_order_filled_qty
        .entry(clean.to_string())
        .or_insert(FixedDecimal::ZERO);
    if filled_qty > *entry {
        *entry = filled_qty;
    }
}

fn total_exited_qty(plan: &GatewayPendingExitPlan) -> FixedDecimal {
    plan.exited_order_filled_qty
        .values()
        .copied()
        .fold(FixedDecimal::ZERO, |acc, q| acc.saturating_add(q))
}

fn remaining_unexited_plan_qty(plan: &GatewayPendingExitPlan, live_qty: FixedDecimal) -> FixedDecimal {
    let exited = total_exited_qty(plan);
    let base = if plan.filled_qty.is_positive() {
        plan.filled_qty
    } else {
        live_qty
    };
    let rem = base.checked_sub(exited).unwrap_or(FixedDecimal::ZERO);
    floor_option_qty(&plan.asset_class, rem.min_val(live_qty))
}

fn entry_is_incomplete(plan: &GatewayPendingExitPlan) -> bool {
    plan.entry_qty.is_positive() && plan.filled_qty < plan.entry_qty
}

fn unrelated_open_closing_qty_for_plan(
    plan: &GatewayPendingExitPlan,
    all_orders: &[Order],
    active_primary_id: Option<&str>,
    expected_cid: Option<&str>,
) -> FixedDecimal {
    let exit_side = exit_side_for_entry(plan.entry_side);
    let exclude_id = active_primary_id.or(plan.primary_exit_order_id.as_deref());
    let filtered: Vec<Order> = all_orders
        .iter()
        .filter(|o| {
            let oid = o.id.trim();
            if exclude_id.is_some_and(|ex| !ex.is_empty() && ex.trim() == oid) {
                // Retain the primary order when it participates in an OCO/bracket sibling group so
                // `sibling_deduped_open_closing_qty` can resolve and exclude its sibling group.
                return true;
            }
            if plan.armed_exit_order_ids.iter().any(|id| id.trim() == oid) {
                return false;
            }
            let cid = o.client_order_id.trim();
            cid.is_empty()
                || !(expected_cid.is_some_and(|c| c == cid)
                    || plan.pending_stop_replace_cid.as_deref() == Some(cid)
                    || plan.pending_resize_replace_cid.as_deref() == Some(cid))
        })
        .cloned()
        .collect();
    gateway_core::policy::sibling_deduped_open_closing_qty(
        &filtered,
        exclude_id,
        &plan.asset_class,
        &plan.symbol,
        exit_side,
    )
}

fn compute_retry_backoff_ms(base_ms: u64, retry_count: u32, plan_id: &str) -> i64 {
    let shift = retry_count.saturating_sub(1).min(8);
    let exp = base_ms.saturating_mul(1u64 << shift);
    let max_ms = (MAX_EXIT_RETRY_BACKOFF_SECS as u64).saturating_mul(1000);
    let bounded = exp.min(max_ms).max(10);
    // Deterministic bounded jitter (0..=20%) derived from plan_id + retry_count.
    let mut hash_byte = retry_count as u64;
    for b in plan_id.bytes() {
        hash_byte = hash_byte.wrapping_mul(31).wrapping_add(b as u64);
    }
    let jitter_pct = hash_byte % 21;
    let with_jitter = bounded.saturating_add(bounded.saturating_mul(jitter_pct) / 100);
    with_jitter.min(max_ms) as i64
}

fn is_retry_due(plan: &GatewayPendingExitPlan) -> bool {
    let Some(ref next_raw) = plan.next_retry_at_utc else {
        return true;
    };
    match DateTime::parse_from_rfc3339(next_raw) {
        Ok(dt) => Utc::now() >= dt.with_timezone(&Utc),
        Err(_) => true,
    }
}

fn mark_plan_retry_pending(
    state: &GatewayState,
    plan: &mut GatewayPendingExitPlan,
    err_detail: String,
) {
    plan.retry_count = plan.retry_count.saturating_add(1);
    let safe_err = state.scrub_error_text(&err_detail);
    plan.last_error = Some(safe_err.clone());
    plan.status = GatewayExitPlanStatus::RetryPending;
    let base_ms = state.config.exit_retry_base_delay.as_millis() as u64;
    let delay_ms = compute_retry_backoff_ms(base_ms.max(10), plan.retry_count, &plan.plan_id);
    plan.next_retry_at_utc =
        Some((Utc::now() + ChronoDuration::milliseconds(delay_ms)).to_rfc3339());

    if plan.retry_count >= EXIT_RETRY_ALERT_THRESHOLD && !plan.alerted_retry_failure {
        plan.alerted_retry_failure = true;
        state.emit_alert(
            TradeAlertKind::BrokerUnavailable,
            &plan.plugin_id,
            Some(plan.symbol.clone()),
            Some(plan.entry_client_order_id.clone()),
            plan.entry_order_id.clone(),
            None,
            format!(
                "[exit_arming_retry] failed arming resting exit for {} after {} attempts: {}",
                plan.symbol, plan.retry_count, safe_err
            ),
        );
    }
}

fn build_exit_order_request(
    plan: &GatewayPendingExitPlan,
    qty: FixedDecimal,
    client_order_id: String,
    supports_oco: bool,
    live_mark_price: Option<FixedDecimal>,
) -> Option<OrderRequest> {
    if !qty.is_positive() {
        return None;
    }
    let exit_side = match plan.entry_side {
        OrderSide::Buy => OrderSide::Sell,
        OrderSide::Sell => OrderSide::Buy,
    };

    if plan.asset_class == AssetClass::UsOption {
        let tp = plan.take_profit_price?;
        return Some(OrderRequest {
            plugin_id: Some(plan.plugin_id.clone()),
            symbol: plan.symbol.clone(),
            asset_class: Some(AssetClass::UsOption),
            side: exit_side,
            order_type: OrderType::Limit,
            order_class: OrderClass::Simple,
            time_in_force: TimeInForce::Day,
            qty: Some(qty),
            notional: None,
            limit_price: Some(tp),
            stop_price: None,
            trail_percent: None,
            trail_price: None,
            extended_hours: false,
            client_order_id,
            position_intent: Some(if exit_side == OrderSide::Sell {
                PositionIntent::SellToClose
            } else {
                PositionIntent::BuyToClose
            }),
            take_profit: None,
            stop_loss: None,
            reference_price: live_mark_price.or(Some(tp)),
            extra: BTreeMap::new(),
        });
    }

    // Equity exit order construction:
    let whole_shares = qty.is_whole_integer() && qty >= FixedDecimal::ONE;

    // 1. Both TP + SL on OCO-capable broker for whole shares -> single atomic OCO (`gtc`).
    if whole_shares {
        if let (Some(tp), Some(sl)) = (plan.take_profit_price, plan.stop_loss_price) {
            if supports_oco {
                return Some(OrderRequest {
                    plugin_id: Some(plan.plugin_id.clone()),
                    symbol: plan.symbol.clone(),
                    asset_class: Some(plan.asset_class.clone()),
                    side: exit_side,
                    order_type: OrderType::Limit,
                    order_class: OrderClass::Oco,
                    time_in_force: TimeInForce::Gtc,
                    qty: Some(qty),
                    notional: None,
                    limit_price: None,
                    stop_price: None,
                    trail_percent: None,
                    trail_price: None,
                    extended_hours: false,
                    client_order_id,
                    position_intent: Some(if exit_side == OrderSide::Sell {
                        PositionIntent::SellToClose
                    } else {
                        PositionIntent::BuyToClose
                    }),
                    take_profit: Some(TakeProfitSpec { limit_price: tp }),
                    stop_loss: Some(StopLossSpec {
                        stop_price: sl,
                        limit_price: plan.stop_loss_limit_price,
                    }),
                    reference_price: live_mark_price.or(Some(tp)),
                    extra: BTreeMap::new(),
                });
            }
        }
    }

    // 2. Take-profit limit resting order (fractional shares MUST use DAY TIF; whole shares use GTC).
    if let Some(tp) = plan.take_profit_price {
        return Some(OrderRequest {
            plugin_id: Some(plan.plugin_id.clone()),
            symbol: plan.symbol.clone(),
            asset_class: Some(plan.asset_class.clone()),
            side: exit_side,
            order_type: OrderType::Limit,
            order_class: OrderClass::Simple,
            time_in_force: if whole_shares {
                TimeInForce::Gtc
            } else {
                TimeInForce::Day
            },
            qty: Some(qty),
            notional: None,
            limit_price: Some(tp),
            stop_price: None,
            trail_percent: None,
            trail_price: None,
            extended_hours: false,
            client_order_id,
            position_intent: Some(if exit_side == OrderSide::Sell {
                PositionIntent::SellToClose
            } else {
                PositionIntent::BuyToClose
            }),
            take_profit: None,
            stop_loss: None,
            reference_price: live_mark_price.or(Some(tp)),
            extra: BTreeMap::new(),
        });
    }

    // 3. Stop-only fallback if only stop_loss_price was specified.
    if let Some(sl) = plan.stop_loss_price {
        let (order_type, limit_price) = match plan.stop_loss_limit_price {
            Some(lim) => (OrderType::StopLimit, Some(lim)),
            None => (OrderType::Stop, None),
        };
        return Some(OrderRequest {
            plugin_id: Some(plan.plugin_id.clone()),
            symbol: plan.symbol.clone(),
            asset_class: Some(plan.asset_class.clone()),
            side: exit_side,
            order_type,
            order_class: OrderClass::Simple,
            time_in_force: if whole_shares {
                TimeInForce::Gtc
            } else {
                TimeInForce::Day
            },
            qty: Some(qty),
            notional: None,
            limit_price,
            stop_price: Some(sl),
            trail_percent: None,
            trail_price: None,
            extended_hours: false,
            client_order_id,
            position_intent: Some(if exit_side == OrderSide::Sell {
                PositionIntent::SellToClose
            } else {
                PositionIntent::BuyToClose
            }),
            take_profit: None,
            stop_loss: None,
            reference_price: live_mark_price.or(Some(sl)),
            extra: BTreeMap::new(),
        });
    }

    None
}

/// Order-id kind token separating take-profit (`tp`) vs triggered software-stop (`sl`) exits.
fn exit_cid_kind(plan: &GatewayPendingExitPlan) -> &'static str {
    if plan.software_stop_triggered {
        "sl"
    } else {
        "tp"
    }
}

const STOP_REPRICE_COOLDOWN_SECS: i64 = 30;

fn is_stop_reprice_due(plan: &GatewayPendingExitPlan) -> bool {
    let Some(ref raw) = plan.last_stop_reprice_at_utc else {
        return true;
    };
    match DateTime::parse_from_rfc3339(raw) {
        Ok(dt) => {
            (Utc::now() - dt.with_timezone(&Utc))
                >= ChronoDuration::seconds(STOP_REPRICE_COOLDOWN_SECS)
        }
        Err(_) => true,
    }
}

async fn reset_plan_awaiting_fill(
    state: &GatewayState,
    mut plan: GatewayPendingExitPlan,
) -> Vec<String> {
    plan.primary_exit_order_id = None;
    plan.armed_exit_order_ids.clear();
    plan.exit_covered_qty = FixedDecimal::ZERO;
    plan.exit_revision = plan.exit_revision.saturating_add(1);
    plan.zero_position_polls = 0;
    plan.software_stop_triggered = false;
    plan.last_stop_reprice_at_utc = None;
    plan.pending_stop_replace_cid = None;
    plan.pending_resize_replace_cid = None;
    plan.status = GatewayExitPlanStatus::AwaitingFill;
    upsert_plan_logged(state, plan, "reset_awaiting_fill").await;
    Vec::new()
}

async fn complete_or_defer_zero_position(
    state: &GatewayState,
    mut plan: GatewayPendingExitPlan,
    entry_still_open: bool,
    confirmed_exit_filled: bool,
    context: &str,
) -> Vec<String> {
    if entry_still_open {
        return reset_plan_awaiting_fill(state, plan).await;
    }
    if !confirmed_exit_filled {
        plan.zero_position_polls = plan.zero_position_polls.saturating_add(1);
        if plan.zero_position_polls < ZERO_POSITION_COMPLETE_GRACE_POLLS {
            let polls = plan.zero_position_polls;
            mark_plan_retry_pending(
                state,
                &mut plan,
                format!(
                    "live position is 0 after fill (grace poll {polls}/{ZERO_POSITION_COMPLETE_GRACE_POLLS}); deferring completion for broker eventual consistency"
                ),
            );
            upsert_plan_logged(state, plan, context).await;
            return Vec::new();
        }
    }
    plan.primary_exit_order_id = None;
    plan.armed_exit_order_ids.clear();
    plan.exit_covered_qty = FixedDecimal::ZERO;
    plan.zero_position_polls = 0;
    plan.status = GatewayExitPlanStatus::Completed;
    upsert_plan_logged(state, plan, context).await;
    Vec::new()
}

fn apply_placed_exit_status(
    plan: &mut GatewayPendingExitPlan,
    order: &Order,
    fallback_qty: FixedDecimal,
) {
    if order.status == OrderStatus::Filled {
        let filled = if order.filled_qty.is_positive() {
            order.filled_qty
        } else {
            order.qty.unwrap_or(fallback_qty)
        };
        record_exit_fill(plan, &order.id, filled);
        if entry_is_incomplete(plan) {
            plan.primary_exit_order_id = None;
            plan.armed_exit_order_ids.clear();
            plan.exit_covered_qty = FixedDecimal::ZERO;
            plan.exit_revision = plan.exit_revision.saturating_add(1);
            plan.software_stop_triggered = false;
            plan.last_stop_reprice_at_utc = None;
            plan.status = GatewayExitPlanStatus::AwaitingFill;
        } else {
            plan.status = GatewayExitPlanStatus::Completed;
        }
    } else if entry_is_incomplete(plan) {
        plan.status = GatewayExitPlanStatus::PartiallyArmed;
    } else {
        plan.status = GatewayExitPlanStatus::Armed;
    }
}

async fn adopt_replaced_exit_order(
    state: &GatewayState,
    plan: &mut GatewayPendingExitPlan,
    replaced: &Order,
    replace_rev: u32,
    fallback_qty: FixedDecimal,
    is_software_stop: bool,
) -> Vec<String> {
    state.seen_fills.lock().await.track_order_id(&replaced.id);
    plan.primary_exit_order_id = Some(replaced.id.clone());
    plan.armed_exit_order_ids = collect_order_and_leg_ids(replaced);
    plan.exit_covered_qty = replaced.qty.unwrap_or(fallback_qty);
    if is_software_stop {
        plan.software_stop_triggered = true;
        plan.pending_stop_replace_cid = None;
    } else {
        plan.pending_resize_replace_cid = None;
    }
    plan.exit_revision = replace_rev;
    plan.retry_count = 0;
    plan.zero_position_polls = 0;
    plan.next_retry_at_utc = None;
    plan.last_error = None;
    plan.status = if entry_is_incomplete(plan) {
        GatewayExitPlanStatus::PartiallyArmed
    } else {
        GatewayExitPlanStatus::Armed
    };
    upsert_plan_logged(state, plan.clone(), "adopt_replaced_exit").await;
    plan.armed_exit_order_ids.clone()
}

enum FailedReplaceOutcome {
    Adopted(Vec<String>),
    OriginalOpenRetryable,
    AmbiguousPending,
}

struct PendingReplaceMeta<'a> {
    replace_cid: &'a str,
    replace_rev: u32,
    fallback_qty: FixedDecimal,
    is_software_stop: bool,
}

async fn reconcile_failed_replace(
    state: &GatewayState,
    plugin: &Arc<dyn BrokerPlugin>,
    plan: &mut GatewayPendingExitPlan,
    orig_order_id: &str,
    meta: PendingReplaceMeta<'_>,
) -> FailedReplaceOutcome {
    let orig_open_non_pending = || async {
        matches!(
            plugin.get_order(orig_order_id).await,
            Ok(Some(ref orig))
                if !orig.status.is_terminal()
                    && !is_in_flight_pending_status(&orig.raw_status)
        )
    };
    let clear_cid = |p: &mut GatewayPendingExitPlan| {
        if meta.is_software_stop {
            p.pending_stop_replace_cid = None;
        } else {
            p.pending_resize_replace_cid = None;
        }
    };
    match plugin.get_order_by_client_id(meta.replace_cid).await {
        Ok(Some(adopted)) if !adopted.status.is_terminal() => {
            let ids = adopt_replaced_exit_order(
                state,
                plan,
                &adopted,
                meta.replace_rev,
                meta.fallback_qty,
                meta.is_software_stop,
            )
            .await;
            FailedReplaceOutcome::Adopted(ids)
        }
        Ok(None) if orig_open_non_pending().await => {
            clear_cid(plan);
            plan.exit_revision = plan.exit_revision.max(meta.replace_rev);
            FailedReplaceOutcome::OriginalOpenRetryable
        }
        Ok(Some(rep))
            if rep.status.is_terminal()
                && rep.status != OrderStatus::Filled
                && orig_open_non_pending().await =>
        {
            clear_cid(plan);
            plan.exit_revision = plan.exit_revision.max(meta.replace_rev);
            FailedReplaceOutcome::OriginalOpenRetryable
        }
        _ => FailedReplaceOutcome::AmbiguousPending,
    }
}

fn is_in_flight_pending_status(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "pending_cancel" | "pending_replace" | "canceling" | "cancelling"
    )
}

async fn probe_canceled_pending_replace(
    state: &GatewayState,
    plugin: &Arc<dyn BrokerPlugin>,
    plan: &mut GatewayPendingExitPlan,
    meta: PendingReplaceMeta<'_>,
    entry_still_open: bool,
    live_qty: FixedDecimal,
    target_exit_qty: &mut FixedDecimal,
) -> Option<Vec<String>> {
    let clear_cid = |p: &mut GatewayPendingExitPlan| {
        if meta.is_software_stop {
            p.pending_stop_replace_cid = None;
        } else {
            p.pending_resize_replace_cid = None;
        }
    };
    let kind_label = if meta.is_software_stop { "stop" } else { "resize" };
    match plugin.get_order_by_client_id(meta.replace_cid).await {
        Ok(Some(rep)) if !rep.status.is_terminal() => Some(
            adopt_replaced_exit_order(
                state,
                plan,
                &rep,
                meta.replace_rev,
                meta.fallback_qty,
                meta.is_software_stop,
            )
            .await,
        ),
        Ok(Some(rep)) if rep.status == OrderStatus::Filled => {
            clear_cid(plan);
            record_exit_fill(plan, &rep.id, rep.filled_qty);
            let remaining = remaining_unexited_plan_qty(plan, live_qty);
            *target_exit_qty = (*target_exit_qty).min_val(remaining);
            if remaining.is_positive() && live_qty > rep.filled_qty {
                if meta.is_software_stop {
                    plan.software_stop_triggered = true;
                }
                plan.exit_revision = plan.exit_revision.saturating_add(2);
                plan.primary_exit_order_id = None;
                plan.armed_exit_order_ids.clear();
                plan.exit_covered_qty = FixedDecimal::ZERO;
                return None;
            }
            if entry_still_open {
                plan.primary_exit_order_id = None;
                plan.armed_exit_order_ids.clear();
                plan.exit_covered_qty = FixedDecimal::ZERO;
                plan.exit_revision = plan.exit_revision.saturating_add(2);
                plan.zero_position_polls = 0;
                plan.software_stop_triggered = false;
                plan.last_stop_reprice_at_utc = None;
                plan.pending_stop_replace_cid = None;
                plan.pending_resize_replace_cid = None;
                plan.status = GatewayExitPlanStatus::AwaitingFill;
                upsert_plan_logged(state, plan.clone(), "probe_replace_filled_open_entry").await;
                return Some(Vec::new());
            }
            let rep_id = rep.id.clone();
            if meta.is_software_stop {
                plan.software_stop_triggered = true;
            }
            plan.primary_exit_order_id = Some(rep.id);
            plan.exit_revision = plan.exit_revision.saturating_add(1);
            plan.armed_exit_order_ids.clear();
            plan.exit_covered_qty = FixedDecimal::ZERO;
            mark_plan_retry_pending(
                state,
                plan,
                format!(
                    "{kind_label} replacement {rep_id} filled ({}) while broker still reports live_qty={live_qty}; deferring position reconciliation",
                    rep.filled_qty
                ),
            );
            upsert_plan_logged(state, plan.clone(), "probe_replace_filled_defer").await;
            Some(Vec::new())
        }
        Ok(other) => {
            clear_cid(plan);
            if let Some(ref rep) = other {
                if rep.filled_qty.is_positive() {
                    record_exit_fill(plan, &rep.id, rep.filled_qty);
                    let remaining = remaining_unexited_plan_qty(plan, live_qty);
                    *target_exit_qty = (*target_exit_qty).min_val(remaining);
                }
            }
            if meta.is_software_stop {
                plan.software_stop_triggered = true;
            }
            plan.exit_revision = plan.exit_revision.saturating_add(2);
            plan.primary_exit_order_id = None;
            plan.armed_exit_order_ids.clear();
            plan.exit_covered_qty = FixedDecimal::ZERO;
            if !target_exit_qty.is_positive() {
                return Some(
                    complete_or_defer_zero_position(
                        state,
                        plan.clone(),
                        entry_still_open,
                        true,
                        "probe_replace_partial_done",
                    )
                    .await,
                );
            }
            None
        }
        Err(err) => {
            mark_plan_retry_pending(
                state,
                plan,
                format!(
                    "probe pending {kind_label} replacement {} failed: {err}",
                    meta.replace_cid
                ),
            );
            upsert_plan_logged(state, plan.clone(), "probe_replace_err").await;
            Some(plan.armed_exit_order_ids.clone())
        }
    }
}

/// Handle a tracked primary exit order whose broker status is `OrderStatus::Canceled`.
/// Returns `Some(ids)` when reconciliation completed/deferred and the caller should return,
/// or `None` when the plan should fall through to Step 7/8 to submit a fresh exit order.
async fn handle_canceled_primary_exit(
    state: &GatewayState,
    plugin: &Arc<dyn BrokerPlugin>,
    plan: &mut GatewayPendingExitPlan,
    prev_order: Option<&Order>,
    entry_still_open: bool,
    live_qty: FixedDecimal,
    target_exit_qty: &mut FixedDecimal,
) -> Option<Vec<String>> {
    let mut probed_any = false;
    for (pending_cid, is_software_stop) in [
        (plan.pending_stop_replace_cid.clone(), true),
        (plan.pending_resize_replace_cid.clone(), false),
    ] {
        if let Some(pending_cid) = pending_cid {
            probed_any = true;
            let meta = PendingReplaceMeta {
                replace_cid: &pending_cid,
                replace_rev: plan.exit_revision.saturating_add(1),
                fallback_qty: *target_exit_qty,
                is_software_stop,
            };
            if let Some(ids) = probe_canceled_pending_replace(
                state,
                plugin,
                plan,
                meta,
                entry_still_open,
                live_qty,
                target_exit_qty,
            )
            .await
            {
                return Some(ids);
            }
        }
    }
    if probed_any {
        return None;
    }
    if let Some(prev) = prev_order {
        if prev.filled_qty.is_positive() {
            record_exit_fill(plan, &prev.id, prev.filled_qty);
            let remaining = remaining_unexited_plan_qty(plan, live_qty);
            *target_exit_qty = (*target_exit_qty).min_val(remaining);
        }
        // An externally replaced exit maps to `OrderStatus::Canceled` with `raw_status == "replaced"`.
        // Do NOT permanently abandon/cancel the plan; clear the stale primary ID, bump revision,
        // and defer one cycle so broker open orders reflect the replacement without duplicating it.
        if prev.raw_status.trim().eq_ignore_ascii_case("replaced") {
            let prev_id = prev.id.clone();
            plan.exit_revision = plan.exit_revision.saturating_add(1);
            plan.primary_exit_order_id = None;
            plan.armed_exit_order_ids.clear();
            plan.exit_covered_qty = FixedDecimal::ZERO;
            mark_plan_retry_pending(
                state,
                plan,
                format!(
                    "tracked exit order {prev_id} was externally replaced (raw_status=replaced); deferring reconciliation"
                ),
            );
            upsert_plan_logged(state, plan.clone(), "externally_replaced_exit").await;
            return Some(Vec::new());
        }
    }
    if plan.software_stop_triggered
        && prev_order.is_some_and(|o| o.client_order_id.starts_with("exit_tp_"))
    {
        if !target_exit_qty.is_positive() {
            return Some(
                complete_or_defer_zero_position(
                    state,
                    plan.clone(),
                    entry_still_open,
                    true,
                    "canceled_tp_filled_done",
                )
                .await,
            );
        }
        plan.exit_revision = plan.exit_revision.saturating_add(1);
        plan.primary_exit_order_id = None;
        plan.armed_exit_order_ids.clear();
        plan.exit_covered_qty = FixedDecimal::ZERO;
        return None;
    }
    plan.status = GatewayExitPlanStatus::Canceled;
    plan.exit_covered_qty = FixedDecimal::ZERO;
    upsert_plan_logged(state, plan.clone(), "primary_exit_canceled").await;
    Some(Vec::new())
}

enum SoftwareStopSessionCheck {
    Ready {
        use_extended_hours_stop: bool,
        force_limit_order: bool,
    },
    DeferClosed {
        reason: String,
    },
    ClockUnavailableRetry {
        reason: String,
    },
}

async fn evaluate_software_stop_session(
    state: &GatewayState,
    plugin: &Arc<dyn BrokerPlugin>,
    plan: &GatewayPendingExitPlan,
    qty: FixedDecimal,
    stop_limit_preview: Option<FixedDecimal>,
) -> SoftwareStopSessionCheck {
    let enforced = state.config.enforce_market_hours || plugin.has_explicit_clock_override();
    if plan.asset_class == AssetClass::UsOption {
        return match plugin.get_clock().await {
            Ok(clock) if clock.can_trade_options && clock.is_open => {
                SoftwareStopSessionCheck::Ready {
                    use_extended_hours_stop: false,
                    force_limit_order: true,
                }
            }
            Ok(clock) => SoftwareStopSessionCheck::DeferClosed {
                reason: format!(
                    "options session closed (phase={}, can_trade_options={})",
                    clock.session_phase, clock.can_trade_options
                ),
            },
            Err(e) if enforced => SoftwareStopSessionCheck::ClockUnavailableRetry {
                reason: format!("get_clock failed for option software stop: {e}"),
            },
            Err(_) => SoftwareStopSessionCheck::Ready {
                use_extended_hours_stop: false,
                force_limit_order: true,
            },
        };
    }

    match plugin.get_clock().await {
        Ok(clock) => {
            if clock.is_open {
                SoftwareStopSessionCheck::Ready {
                    use_extended_hours_stop: false,
                    force_limit_order: false,
                }
            } else if clock.is_extended_hours {
                let allow_ext = state.current_risk_policy().allow_extended_hours
                    && plugin.metadata().capabilities.supports_extended_hours;
                let whole_qty = qty.is_whole_integer() && qty >= FixedDecimal::ONE;
                let overnight_ok = if clock.session_phase.trim().eq_ignore_ascii_case("overnight") {
                    plugin
                        .get_asset(&plan.symbol)
                        .await
                        .map(|a| a.overnight_tradable)
                        .unwrap_or(false)
                } else {
                    true
                };
                if allow_ext && whole_qty && stop_limit_preview.is_some() && overnight_ok {
                    SoftwareStopSessionCheck::Ready {
                        use_extended_hours_stop: true,
                        force_limit_order: true,
                    }
                } else {
                    SoftwareStopSessionCheck::DeferClosed {
                        reason: format!(
                            "extended-hours equity stop ineligible (allow_ext={allow_ext}, whole_qty={whole_qty}, has_limit={}, overnight_ok={overnight_ok})",
                            stop_limit_preview.is_some()
                        ),
                    }
                }
            } else {
                SoftwareStopSessionCheck::DeferClosed {
                    reason: format!(
                        "equity market closed / break (phase={})",
                        clock.session_phase
                    ),
                }
            }
        }
        Err(e) if enforced => {
            SoftwareStopSessionCheck::ClockUnavailableRetry {
                reason: format!("get_clock failed for equity software stop: {e}"),
            }
        }
        Err(_) => SoftwareStopSessionCheck::Ready {
            // Never silently downgrade to blind Market when session clock is unavailable.
            use_extended_hours_stop: false,
            force_limit_order: true,
        },
    }
}

fn build_software_stop_order_request(
    plan: &GatewayPendingExitPlan,
    stop_qty: FixedDecimal,
    stop_cid: String,
    live_mark: Option<FixedDecimal>,
    use_extended_hours_stop: bool,
    force_limit_order: bool,
) -> Option<OrderRequest> {
    let exit_side = exit_side_for_entry(plan.entry_side);
    let needs_limit = plan.asset_class == AssetClass::UsOption
        || plan.stop_loss_limit_price.is_some()
        || use_extended_hours_stop
        || force_limit_order;
    let stop_limit_px = if needs_limit {
        let px = plan.stop_loss_limit_price.or(live_mark)?;
        if !px.is_positive() {
            return None;
        }
        Some(px)
    } else {
        None
    };
    let effective_ext = use_extended_hours_stop
        && stop_limit_px.is_some()
        && stop_qty.is_whole_integer()
        && stop_qty >= FixedDecimal::ONE;
    Some(OrderRequest {
        plugin_id: Some(plan.plugin_id.clone()),
        symbol: plan.symbol.clone(),
        asset_class: Some(plan.asset_class.clone()),
        side: exit_side,
        order_type: if stop_limit_px.is_some() {
            OrderType::Limit
        } else {
            OrderType::Market
        },
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Day,
        qty: Some(stop_qty),
        notional: None,
        limit_price: stop_limit_px,
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: effective_ext,
        client_order_id: stop_cid,
        position_intent: Some(exit_position_intent(exit_side)),
        take_profit: None,
        stop_loss: None,
        reference_price: stop_limit_px.or(live_mark),
        extra: BTreeMap::new(),
    })
}

/// Wait for a canceled order to reach a confirmed terminal status on the broker.
/// A capped history or a missing direct lookup cannot confirm cancellation.
pub async fn wait_for_order_terminal(
    plugin: &dyn BrokerPlugin,
    order_id: &str,
    symbol: &str,
) -> Result<Option<Order>, GatewayError> {
    let mut last_err: Option<GatewayError> = None;
    for attempt in 0..8 {
        match plugin
            .list_orders(&OrderFilter {
                status: Some("all".to_string()),
                limit: Some(250),
                symbols: vec![symbol.to_string()],
            })
            .await
        {
            Ok(orders) => {
                if let Some(found) = find_order_recursive(&orders, order_id) {
                    if found.status.is_terminal() {
                        return Ok(Some(found.clone()));
                    }
                    last_err = Some(GatewayError::Unavailable(format!(
                        "order {order_id} remained non-terminal ({}) after cancel",
                        found.raw_status
                    )));
                } else {
                    last_err = Some(match plugin.get_order(order_id).await {
                        Ok(Some(order)) if order.id == order_id && order.symbol == symbol
                            && order.status.is_terminal() => return Ok(Some(order)),
                        Err(e) => e,
                        _ => GatewayError::Unavailable(format!("cancel unconfirmed for {order_id}")),
                    });
                }
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
        if attempt + 1 < 8 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    Err(last_err.unwrap_or_else(|| {
        GatewayError::Unavailable(format!(
            "timed out waiting for order {order_id} to reach terminal state"
        ))
    }))
}

fn collect_order_and_leg_ids(order: &Order) -> Vec<String> {
    let mut ids = Vec::new();
    if !order.id.trim().is_empty() {
        ids.push(order.id.clone());
    }
    for leg in &order.legs {
        for leg_id in collect_order_and_leg_ids(leg) {
            if !ids.contains(&leg_id) {
                ids.push(leg_id);
            }
        }
    }
    ids
}

fn collect_active_child_leg_ids(entry_order_id: &str, all_orders: &[Order]) -> Vec<String> {
    let mut ids = Vec::new();
    for ord in all_orders {
        if ord.id == entry_order_id {
            for leg in &ord.legs {
                if !leg.status.is_terminal() && !ids.contains(&leg.id) {
                    ids.push(leg.id.clone());
                }
            }
        } else if !ord.status.is_terminal()
            && ord.parent_order_id.as_deref() == Some(entry_order_id)
            && !ids.contains(&ord.id)
        {
            ids.push(ord.id.clone());
        }
    }
    ids
}

async fn abort_rearm_on_cancel_fill(
    state: &GatewayState,
    mut plan: GatewayPendingExitPlan,
    found: &Order,
    context: &str,
) -> Vec<String> {
    let filled = if found.filled_qty.is_positive() {
        found.filled_qty
    } else if found.status == OrderStatus::Filled {
        found.qty.unwrap_or(FixedDecimal::ZERO)
    } else {
        FixedDecimal::ZERO
    };
    record_exit_fill(&mut plan, &found.id, filled);
    plan.primary_exit_order_id = if found.status == OrderStatus::Canceled {
        None
    } else {
        Some(found.id.clone())
    };
    plan.armed_exit_order_ids.clear();
    plan.exit_covered_qty = FixedDecimal::ZERO;
    mark_plan_retry_pending(
        state,
        &mut plan,
        format!(
            "exit order {} had fill activity during cancel (status={:?}, filled_qty={}); aborting re-arm pending position reconciliation",
            found.id, found.status, found.filled_qty
        ),
    );
    upsert_plan_logged(state, plan, context).await;
    Vec::new()
}

/// Core idempotent arm / upsize / re-arm execution for a single [`GatewayPendingExitPlan`].
///
/// Always clamps exit quantity `<= live broker position_qty` (for both long and short entries,
/// minus any unrelated open closing orders on the symbol) and probes `get_order_by_client_id`
/// on timeout/retry so duplicate exits are impossible.
pub async fn arm_or_upsize_exit_for_plan(
    state: &GatewayState,
    plugin: &Arc<dyn BrokerPlugin>,
    plan_id: &str,
    observed_filled_qty_hint: Option<FixedDecimal>,
) -> Vec<String> {
    let _guard = state.exit_arming_lock.lock().await;

    let Some(mut plan) = state.exit_plans.lock().await.get(plan_id) else {
        return Vec::new();
    };
    let halt = state.current_kill_switch();
    if plan.status.is_terminal() || (halt.enabled && !halt.allow_risk_reducing_closes) {
        return plan.armed_exit_order_ids;
    }
    if plan.status == GatewayExitPlanStatus::RetryPending
        && observed_filled_qty_hint.is_none()
        && !is_retry_due(&plan)
    {
        return plan.armed_exit_order_ids;
    }

    let plugin_meta = plugin.metadata();
    if state
        .config
        .live_locks
        .validate(state.config.environment, plugin_meta.environment)
        .is_err()
    {
        return plan.armed_exit_order_ids;
    }

    // Keep cumulative fill evidence across outages, including failures before entry lookup.
    if let Some(hint) = observed_filled_qty_hint {
        if hint > plan.filled_qty && (plan.entry_qty.is_zero() || hint <= plan.entry_qty) {
            plan.filled_qty = hint;
        }
    }

    // 1. Fetch live broker positions and orders for this symbol.
    let mut positions = match plugin.list_positions().await {
        Ok(p) => p,
        Err(e) => {
            mark_plan_retry_pending(state, &mut plan, format!("list_positions failed: {e}"));
            upsert_plan_logged(state, plan.clone(), "list_positions_err").await;
            return plan.armed_exit_order_ids;
        }
    };
    let mut all_orders = match plugin
        .list_orders(&OrderFilter {
            status: Some("all".to_string()),
            limit: Some(250),
            symbols: vec![plan.symbol.clone()],
        })
        .await
    {
        Ok(o) => o,
        Err(e) => {
            mark_plan_retry_pending(state, &mut plan, format!("list_orders failed: {e}"));
            upsert_plan_logged(state, plan.clone(), "list_orders_err").await;
            return plan.armed_exit_order_ids;
        }
    };

    // 2. Reconcile entry order status & cumulative filled quantity (survives crash during submit).
    let mut entry_order = all_orders
        .iter()
        .find(|o| {
            plan.entry_order_id.as_deref() == Some(o.id.as_str())
                || o.client_order_id == plan.entry_client_order_id
        })
        .cloned();
    if entry_order.is_none() {
        match plugin.get_order_by_client_id(&plan.entry_client_order_id).await {
            Ok(found) => entry_order = found,
            Err(err) => {
                mark_plan_retry_pending(state, &mut plan, format!("entry lookup failed: {err}"));
                // A missing position does not close an incomplete entry. Keep its exit IDs
                // until a successful read can reconcile any fills on those orders.
                if plan.filled_qty.is_positive()
                    && entry_is_incomplete(&plan)
                    && live_position_for_side(&positions, &plan.symbol, plan.entry_side).is_none()
                {
                    plan.status = GatewayExitPlanStatus::AwaitingFill;
                }
                upsert_plan_logged(state, plan.clone(), "entry_lookup_error").await;
                return plan.armed_exit_order_ids;
            }
        }
    }

    if let Some(ref entry) = entry_order {
        if plan.entry_order_id.is_none() {
            plan.entry_order_id = Some(entry.id.clone());
        }
        if entry.filled_qty > plan.filled_qty {
            plan.filled_qty = entry.filled_qty;
        }
        if plan.entry_qty.is_zero() {
            if let Some(q) = entry.qty {
                plan.entry_qty = q;
            }
        }
        if matches!(
            entry.status,
            OrderStatus::Canceled | OrderStatus::Expired | OrderStatus::Rejected
        ) && plan.filled_qty.is_zero()
        {
            plan.status = GatewayExitPlanStatus::Canceled;
            upsert_plan_logged(state, plan, "entry_terminal_zero_fill").await;
            return Vec::new();
        }
        if plan.status == GatewayExitPlanStatus::Submitting {
            plan.status = GatewayExitPlanStatus::AwaitingFill;
        }
    } else if plan.status == GatewayExitPlanStatus::Submitting && plan.filled_qty.is_zero() {
        // Entry was write-ahead persisted before submit, but broker doesn't know about it.
        if let Ok(created) = DateTime::parse_from_rfc3339(&plan.created_at_utc) {
            let age = Utc::now().signed_duration_since(created.with_timezone(&Utc));
            let submission = crate::submission::Submission::new(
                &state.config.vault_dir, &plan.plugin_id, &plan.entry_client_order_id,
            );
            if age.num_seconds() > SUBMITTING_ORPHAN_GRACE_SECS && submission.check_absent().is_ok() {
                plan.status = GatewayExitPlanStatus::Canceled;
                plan.last_error = Some(
                    "write-ahead entry order not found on broker after grace window".to_string(),
                );
                upsert_plan_logged(state, plan, "submitting_orphan_expired").await;
                return Vec::new();
            }
        }
    }

    // 3. Check live broker position quantity matching `plan.entry_side` (positive for Buy, negative for Sell).
    let live_pos = live_position_for_side(&positions, &plan.symbol, plan.entry_side);
    let mut live_qty = live_pos
        .and_then(|p| p.qty.abs().ok())
        .unwrap_or(FixedDecimal::ZERO);

    if live_qty.is_positive() {
        plan.zero_position_polls = 0;
        plan.position_seen_live = true;
    }

    if plan.filled_qty.is_zero() {
        upsert_plan_logged(state, plan.clone(), "awaiting_first_fill").await;
        return plan.armed_exit_order_ids;
    }
    let entry_still_open = entry_order
        .as_ref()
        .map_or(entry_is_incomplete(&plan), |e| !e.status.is_terminal());
    if plan.filled_qty.is_positive() && live_qty.is_zero() {
        // Only mark Completed immediately if a tracked exit order is confirmed Filled; otherwise
        // allow a bounded grace period so broker eventual consistency right after an entry fill
        // does not prematurely drop exit protection.
        let has_confirmed_filled_exit = plan
            .primary_exit_order_id
            .as_deref()
            .and_then(|id| find_order_recursive(&all_orders, id))
            .is_some_and(|o| o.status == OrderStatus::Filled)
            || plan.armed_exit_order_ids.iter().any(|id| {
                find_order_recursive(&all_orders, id)
                    .is_some_and(|o| o.status == OrderStatus::Filled)
            });
        return complete_or_defer_zero_position(
            state,
            plan,
            entry_still_open,
            has_confirmed_filled_exit,
            "step3_zero_live_qty",
        )
        .await;
    }

    let mut target_exit_qty = remaining_unexited_plan_qty(&plan, live_qty);
    if !target_exit_qty.is_positive() {
        if plan.filled_qty.is_positive() && total_exited_qty(&plan) >= plan.filled_qty {
            return complete_or_defer_zero_position(
                state,
                plan,
                entry_still_open,
                true,
                "step3_plan_fully_exited",
            )
            .await;
        }
        return plan.armed_exit_order_ids;
    }

    // 4. Native broker bracket child-leg detection: NEVER duplicate native broker legs!
    if let Some(ref entry_id) = plan.entry_order_id {
        if detect_active_child_legs(
            entry_order.as_ref(),
            entry_id,
            &plan.symbol,
            plan.entry_side,
            &all_orders,
        ) {
            let child_ids = collect_active_child_leg_ids(entry_id, &all_orders);
            plan.armed_exit_order_ids = child_ids.clone();
            plan.exit_covered_qty = target_exit_qty;
            plan.status = if entry_is_incomplete(&plan) {
                GatewayExitPlanStatus::PartiallyArmed
            } else {
                GatewayExitPlanStatus::Armed
            };
            plan.retry_count = 0;
            plan.next_retry_at_utc = None;
            plan.last_error = None;
            upsert_plan_logged(state, plan, "native_child_legs_detected").await;
            return child_ids;
        }
    }

    let open_orders: Vec<&Order> = all_orders
        .iter()
        .filter(|o| !o.status.is_terminal())
        .collect();
    let expected_cid = deterministic_gateway_exit_client_order_id(
        plan.idempotency_key(),
        exit_cid_kind(&plan),
        plan.exit_revision,
    );

    // 5. Locate existing active resting exit order (by tracked ID or deterministic client_order_id).
    let mut active_primary: Option<Order> = open_orders
        .iter()
        .find(|o| {
            plan.primary_exit_order_id.as_deref() == Some(o.id.as_str())
                || o.client_order_id == expected_cid
        })
        .copied()
        .cloned();

    // Check tracked `primary_exit_order_id` terminal status FIRST before falling back to `expected_cid`
    // so an explicitly-canceled or filled AI-replaced exit order is never overridden by an older v1 order!
    let mut skip_expected_cid_probe = false;
    if active_primary.is_none() {
        if let Some(prev_id) = plan.primary_exit_order_id.clone() {
            if let Some(prev_order) = find_order_recursive(&all_orders, &prev_id) {
                if prev_order.status.is_terminal() {
                    skip_expected_cid_probe = true;
                    if prev_order.status == OrderStatus::Canceled {
                        if let Some(done_ids) = handle_canceled_primary_exit(
                            state,
                            plugin,
                            &mut plan,
                            Some(prev_order),
                            entry_still_open,
                            live_qty,
                            &mut target_exit_qty,
                        )
                        .await
                        {
                            return done_ids;
                        }
                    }
                }
            }
        }
    }

    // If not in open_orders, probe broker `get_order_by_client_id` to catch ambiguous timeouts!
    if active_primary.is_none() && !skip_expected_cid_probe {
        match plugin.get_order_by_client_id(&expected_cid).await {
            Ok(Some(by_cid)) => {
                if !by_cid.status.is_terminal() {
                    info!(
                        plan_id = %plan.plan_id,
                        symbol = %plan.symbol,
                        adopted_order_id = %by_cid.id,
                        client_order_id = %expected_cid,
                        "adopted already-accepted exit order by deterministic client_order_id"
                    );
                    active_primary = Some(by_cid);
                } else if matches!(
                    by_cid.status,
                    OrderStatus::Expired
                        | OrderStatus::Canceled
                        | OrderStatus::Rejected
                        | OrderStatus::Filled
                ) {
                    if by_cid.status == OrderStatus::Filled || by_cid.filled_qty.is_positive() {
                        let filled = if by_cid.filled_qty.is_positive() {
                            by_cid.filled_qty
                        } else {
                            by_cid.qty.unwrap_or(FixedDecimal::ZERO)
                        };
                        record_exit_fill(&mut plan, &by_cid.id, filled);
                        let rem = remaining_unexited_plan_qty(&plan, live_qty);
                        if !rem.is_positive() {
                            return complete_or_defer_zero_position(
                                state,
                                plan,
                                entry_still_open,
                                true,
                                "by_cid_filled_done",
                            )
                            .await;
                        }
                        target_exit_qty = target_exit_qty.min_val(rem);
                    }
                    // Previous revision reached terminal state while remaining plan qty is still open:
                    // bump revision so we can cleanly re-arm (e.g. next-day option DAY expiration).
                    plan.exit_revision = plan.exit_revision.saturating_add(1);
                    plan.primary_exit_order_id = None;
                    plan.armed_exit_order_ids.clear();
                    plan.exit_covered_qty = FixedDecimal::ZERO;
                }
            }
            Ok(None) | Err(GatewayError::NotFound(_)) => {}
            Err(e) => {
                mark_plan_retry_pending(
                    state,
                    &mut plan,
                    format!("get_order_by_client_id({expected_cid}) failed: {e}"),
                );
                upsert_plan_logged(state, plan.clone(), "probe_expected_cid_err").await;
                return plan.armed_exit_order_ids;
            }
        }
    }

    // Cross-owner coverage: subtract ALL unrelated open closing orders on `plan.symbol` so
    // gateway never submits duplicate exits on top of agent-owned exits or sibling lots.
    let unrelated_open_qty = unrelated_open_closing_qty_for_plan(
        &plan,
        &all_orders,
        active_primary.as_ref().map(|o| o.id.as_str()),
        Some(&expected_cid),
    );
    let available_live_qty = floor_option_qty(
        &plan.asset_class,
        live_qty
            .checked_sub(unrelated_open_qty)
            .unwrap_or(FixedDecimal::ZERO),
    );
    target_exit_qty = floor_option_qty(&plan.asset_class, target_exit_qty.min_val(available_live_qty));

    // 6. Active resting exit exists -> check for software stop trigger or partial-fill upsizing!
    if let Some(active) = active_primary {
        plan.primary_exit_order_id = Some(active.id.clone());
        if !is_in_flight_pending_status(&active.raw_status) {
            for is_stop in [true, false] {
                let pending_cid = if is_stop {
                    plan.pending_stop_replace_cid.clone()
                } else {
                    plan.pending_resize_replace_cid.clone()
                };
                if let Some(pending_cid) = pending_cid {
                    match plugin.get_order_by_client_id(&pending_cid).await {
                        Ok(Some(rep)) if !rep.status.is_terminal() => {
                            if rep.id != active.id {
                                let replace_rev = plan.exit_revision.saturating_add(1);
                                return adopt_replaced_exit_order(
                                    state,
                                    &mut plan,
                                    &rep,
                                    replace_rev,
                                    target_exit_qty,
                                    is_stop,
                                )
                                .await;
                            }
                            if is_stop {
                                plan.pending_stop_replace_cid = None;
                            } else {
                                plan.pending_resize_replace_cid = None;
                            }
                            plan.exit_revision = plan.exit_revision.saturating_add(1);
                            upsert_plan_logged(state, plan.clone(), "clear_inplace_replace_cid")
                                .await;
                        }
                        Ok(None) => {
                            if is_stop {
                                plan.pending_stop_replace_cid = None;
                            } else {
                                plan.pending_resize_replace_cid = None;
                            }
                            upsert_plan_logged(state, plan.clone(), "clear_missing_replace_cid")
                                .await;
                        }
                        Ok(Some(rep))
                            if rep.status.is_terminal() && rep.status != OrderStatus::Filled =>
                        {
                            if is_stop {
                                plan.pending_stop_replace_cid = None;
                            } else {
                                plan.pending_resize_replace_cid = None;
                            }
                            plan.exit_revision = plan.exit_revision.saturating_add(1);
                            upsert_plan_logged(state, plan.clone(), "clear_terminal_replace_cid")
                                .await;
                        }
                        _ => {}
                    }
                }
            }
        }
        let remaining_covered = active
            .qty
            .unwrap_or(FixedDecimal::ZERO)
            .checked_sub(active.filled_qty)
            .unwrap_or(FixedDecimal::ZERO);

        // Software-OCO stop monitoring for options / non-OCO equities:
        // If live mark crosses stop_loss_price (`<= sl` for long, `>= sl` for short) while position
        // is open and market allows trading, cancel the resting TP order first, verify terminal
        // without fill activity, re-read live qty, and submit protective stop exit!
        let is_software_stop_active =
            plan.software_stop_triggered || active.client_order_id.starts_with("exit_sl_");
        let needs_software_stop = !is_software_stop_active
            && !matches!(active.order_class, OrderClass::Oco | OrderClass::Bracket)
            && plan.stop_loss_price.is_some_and(|sl| {
                live_pos.is_some_and(|p| {
                    p.current_price.is_positive()
                        && match plan.entry_side {
                            OrderSide::Buy => p.current_price <= sl,
                            OrderSide::Sell => p.current_price >= sl,
                        }
                })
            });
        if needs_software_stop {
            let stop_limit_preview = plan.stop_loss_limit_price.or_else(|| {
                live_pos
                    .map(|p| p.current_price)
                    .filter(|p| p.is_positive())
            });
            let session_check = evaluate_software_stop_session(
                state,
                plugin,
                &plan,
                target_exit_qty.max_val(remaining_covered.min_val(live_qty)),
                stop_limit_preview,
            )
            .await;
            match session_check {
                SoftwareStopSessionCheck::ClockUnavailableRetry { reason } => {
                    mark_plan_retry_pending(state, &mut plan, reason);
                    upsert_plan_logged(state, plan.clone(), "software_stop_clock_unavailable")
                        .await;
                    return plan.armed_exit_order_ids;
                }
                SoftwareStopSessionCheck::DeferClosed { .. } => {}
                SoftwareStopSessionCheck::Ready {
                    use_extended_hours_stop,
                    force_limit_order,
                } => {
                    if let Err(e) = plugin.cancel_order(&active.id).await {
                        mark_plan_retry_pending(
                            state,
                            &mut plan,
                            format!("software stop cancel of TP {} failed: {e}", active.id),
                        );
                        upsert_plan_logged(state, plan.clone(), "software_stop_cancel_err").await;
                        return plan.armed_exit_order_ids;
                    }
                    plan.software_stop_triggered = true;
                    upsert_plan_logged(state, plan.clone(), "software_stop_triggered").await;

                    match wait_for_order_terminal(plugin.as_ref(), &active.id, &plan.symbol).await {
                        Ok(Some(found))
                            if found.status == OrderStatus::Filled
                                || found.filled_qty.is_positive() =>
                        {
                            return abort_rearm_on_cancel_fill(
                                state,
                                plan,
                                &found,
                                "software_stop_cancel_filled",
                            )
                            .await;
                        }
                        Err(wait_err) => {
                            mark_plan_retry_pending(
                                state,
                                &mut plan,
                                format!("software stop cancel did not confirm terminal: {wait_err}"),
                            );
                            upsert_plan_logged(state, plan.clone(), "software_stop_wait_err").await;
                            return plan.armed_exit_order_ids;
                        }
                        Ok(_) => {}
                    }
                    plan.exit_revision = plan.exit_revision.saturating_add(1);
                    plan.primary_exit_order_id = None;
                    plan.armed_exit_order_ids.clear();
                    plan.exit_covered_qty = FixedDecimal::ZERO;
                    upsert_plan_logged(state, plan.clone(), "software_stop_tp_canceled").await;

                    let fresh_positions = match plugin.list_positions().await {
                        Ok(p) => p,
                        Err(pos_err) => {
                            mark_plan_retry_pending(
                                state,
                                &mut plan,
                                format!(
                                    "list_positions after software stop cancel failed: {pos_err}"
                                ),
                            );
                            upsert_plan_logged(state, plan.clone(), "software_stop_pos_err").await;
                            return plan.armed_exit_order_ids;
                        }
                    };
                    let fresh_qty =
                        live_abs_qty_for_side(&fresh_positions, &plan.symbol, plan.entry_side);
                    if !fresh_qty.is_positive() {
                        return complete_or_defer_zero_position(
                            state,
                            plan,
                            entry_still_open,
                            false,
                            "software_stop_fresh_zero",
                        )
                        .await;
                    }
                    let fresh_orders = plugin
                        .list_orders(&OrderFilter {
                            status: Some("open".to_string()),
                            limit: Some(250),
                            symbols: vec![plan.symbol.clone()],
                        })
                        .await
                        .unwrap_or_else(|_| all_orders.clone());
                    let fresh_unrelated = unrelated_open_closing_qty_for_plan(
                        &plan,
                        &fresh_orders,
                        Some(&active.id),
                        None,
                    );
                    let fresh_available = floor_option_qty(
                        &plan.asset_class,
                        fresh_qty
                            .checked_sub(fresh_unrelated)
                            .unwrap_or(FixedDecimal::ZERO),
                    );
                    let stop_qty = floor_option_qty(
                        &plan.asset_class,
                        remaining_unexited_plan_qty(&plan, fresh_qty).min_val(fresh_available),
                    );
                    if !stop_qty.is_positive() {
                        plan.exit_covered_qty = FixedDecimal::ZERO;
                        plan.status = if entry_is_incomplete(&plan) {
                            GatewayExitPlanStatus::PartiallyArmed
                        } else {
                            GatewayExitPlanStatus::Armed
                        };
                        upsert_plan_logged(state, plan, "software_stop_covered_by_unrelated").await;
                        return Vec::new();
                    }
                    let stop_cid = deterministic_gateway_exit_client_order_id(
                        plan.idempotency_key(),
                        "sl",
                        plan.exit_revision,
                    );
                    let live_mark =
                        live_position_for_side(&fresh_positions, &plan.symbol, plan.entry_side)
                            .map(|p| p.current_price)
                            .filter(|p| p.is_positive())
                            .or_else(|| {
                                live_pos
                                    .map(|p| p.current_price)
                                    .filter(|p| p.is_positive())
                            });
                    let Some(stop_req) = build_software_stop_order_request(
                        &plan,
                        stop_qty,
                        stop_cid,
                        live_mark,
                        use_extended_hours_stop,
                        force_limit_order,
                    ) else {
                        mark_plan_retry_pending(
                            state,
                            &mut plan,
                            "software stop limit order requires stop_loss_limit_price or positive live mark"
                                .to_string(),
                        );
                        upsert_plan_logged(state, plan.clone(), "software_stop_no_limit").await;
                        return plan.armed_exit_order_ids;
                    };
                    let wire_stop = match plugin.customize_wire_order(&stop_req) {
                        Ok(w) => w,
                        Err(e) => {
                            mark_plan_retry_pending(
                                state,
                                &mut plan,
                                format!("software stop customize_wire_order failed: {e}"),
                            );
                            upsert_plan_logged(state, plan.clone(), "software_stop_customize_err")
                                .await;
                            return plan.armed_exit_order_ids;
                        }
                    };
                    match plugin.submit_order(&wire_stop).await {
                        Ok(placed) => {
                            state.seen_fills.lock().await.track_order_id(&placed.id);
                            plan.primary_exit_order_id = Some(placed.id.clone());
                            plan.armed_exit_order_ids = collect_order_and_leg_ids(&placed);
                            plan.exit_covered_qty = stop_qty;
                            plan.last_stop_reprice_at_utc = Some(Utc::now().to_rfc3339());
                            plan.retry_count = 0;
                            plan.next_retry_at_utc = None;
                            plan.last_error = None;
                            apply_placed_exit_status(&mut plan, &placed, stop_qty);
                            upsert_plan_logged(state, plan.clone(), "software_stop_submitted")
                                .await;
                            state.emit_alert(
                                TradeAlertKind::OrderSubmitted,
                                &plan.plugin_id,
                                Some(plan.symbol.clone()),
                                Some(placed.client_order_id.clone()),
                                Some(placed.id.clone()),
                                None,
                                format!(
                                    "[software_oco_stop] triggered protective stop exit for {} qty={}",
                                    plan.symbol, stop_qty
                                ),
                            );
                            return plan.armed_exit_order_ids;
                        }
                        Err(e) => {
                            mark_plan_retry_pending(
                                state,
                                &mut plan,
                                format!("software stop submit failed: {e}"),
                            );
                            upsert_plan_logged(state, plan.clone(), "software_stop_submit_err")
                                .await;
                            return plan.armed_exit_order_ids;
                        }
                    }
                }
            }
        }

        // Self-heal persisted plans whose resting order is already `exit_sl_*` BEFORE any
        // upsize/downsize cancel+resubmit so re-submission preserves `sl` instead of `tp`.
        if active.client_order_id.starts_with("exit_sl_") && !plan.software_stop_triggered {
            plan.software_stop_triggered = true;
        }

        // Partial-fill upsize OR manual-partial-close downsize:
        // - If `target_exit_qty > remaining_covered`, upsize resting exit to cover newly filled qty.
        // - If `remaining_covered > available_live_qty`, downsize resting exit to `target_exit_qty`
        //   (<= available_live_qty) so an external/manual partial close or sibling exit can NEVER
        //   cause the resting exit to oversell / flip the position!
        let awaiting_canceled_tp_terminal =
            plan.software_stop_triggered && active.client_order_id.starts_with("exit_tp_");
        let needs_upsize = target_exit_qty > remaining_covered;
        let needs_downsize =
            remaining_covered > available_live_qty && target_exit_qty < remaining_covered;
        if !awaiting_canceled_tp_terminal && (needs_upsize || needs_downsize) {
            if is_in_flight_pending_status(&active.raw_status)
                || plan.pending_stop_replace_cid.is_some()
                || plan.pending_resize_replace_cid.is_some()
            {
                return plan.armed_exit_order_ids;
            }
            let resize_verb = if needs_downsize {
                "downsized"
            } else {
                "upsized"
            };
            if plugin_meta.capabilities.supports_order_replace && target_exit_qty.is_positive() {
                let replace_rev = plan.exit_revision.saturating_add(1);
                let replace_cid = deterministic_gateway_exit_client_order_id(
                    plan.idempotency_key(),
                    exit_cid_kind(&plan),
                    replace_rev,
                );
                // Brokers expect total order quantity (remaining target + already-filled quantity).
                let replace_total_qty = target_exit_qty.saturating_add(active.filled_qty);
                plan.pending_resize_replace_cid = Some(replace_cid.clone());
                upsert_plan_logged(state, plan.clone(), "resize_pending_cid").await;
                let replace_req = ReplaceOrderRequest {
                    plugin_id: Some(plan.plugin_id.clone()),
                    qty: Some(replace_total_qty),
                    client_order_id: Some(replace_cid.clone()),
                    ..Default::default()
                };
                let replace_err = match plugin.replace_order(&active.id, &replace_req).await {
                    Ok(replaced) => {
                        let ids = adopt_replaced_exit_order(
                            state,
                            &mut plan,
                            &replaced,
                            replace_rev,
                            replace_total_qty,
                            false,
                        )
                        .await;
                        info!(
                            plan_id = %plan.plan_id,
                            symbol = %plan.symbol,
                            exit_order_id = %replaced.id,
                            new_qty = %replace_total_qty,
                            action = resize_verb,
                            "resized resting exit order to match live position qty"
                        );
                        return ids;
                    }
                    Err(e) => {
                        match reconcile_failed_replace(
                            state,
                            plugin,
                            &mut plan,
                            &active.id,
                            PendingReplaceMeta {
                                replace_cid: &replace_cid,
                                replace_rev,
                                fallback_qty: replace_total_qty,
                                is_software_stop: false,
                            },
                        )
                        .await
                        {
                            FailedReplaceOutcome::Adopted(ids) => {
                                info!(
                                    plan_id = %plan.plan_id,
                                    symbol = %plan.symbol,
                                    new_qty = %replace_total_qty,
                                    action = resize_verb,
                                    "adopted already-accepted exit resize replacement via client_order_id"
                                );
                                return ids;
                            }
                            FailedReplaceOutcome::AmbiguousPending => {
                                mark_plan_retry_pending(
                                    state,
                                    &mut plan,
                                    format!(
                                        "replace_order resize failed with pending recovery: {e}"
                                    ),
                                );
                                upsert_plan_logged(state, plan.clone(), "resize_ambiguous").await;
                                return plan.armed_exit_order_ids;
                            }
                            FailedReplaceOutcome::OriginalOpenRetryable => e,
                        }
                    }
                };
                match replace_err {
                    GatewayError::Unavailable(msg) => {
                        mark_plan_retry_pending(
                            state,
                            &mut plan,
                            format!("replace_order resize unavailable: {msg}"),
                        );
                        upsert_plan_logged(state, plan.clone(), "resize_unavailable").await;
                        return plan.armed_exit_order_ids;
                    }
                    e => {
                        warn!(
                            plan_id = %plan.plan_id,
                            symbol = %plan.symbol,
                            error = %e,
                            "replace_order resize rejected; falling back to verified cancel+replace"
                        );
                        if let Err(cancel_err) = plugin.cancel_order(&active.id).await {
                            mark_plan_retry_pending(
                                state,
                                &mut plan,
                                format!("cancel before resize failed: {cancel_err}"),
                            );
                            upsert_plan_logged(state, plan.clone(), "resize_cancel_err").await;
                            return plan.armed_exit_order_ids;
                        }
                        match wait_for_order_terminal(plugin.as_ref(), &active.id, &plan.symbol)
                            .await
                        {
                            Ok(Some(found))
                                if found.status == OrderStatus::Filled
                                    || found.filled_qty.is_positive() =>
                            {
                                return abort_rearm_on_cancel_fill(
                                    state,
                                    plan,
                                    &found,
                                    "resize_fallback_cancel_filled",
                                )
                                .await;
                            }
                            Err(wait_err) => {
                                mark_plan_retry_pending(
                                    state,
                                    &mut plan,
                                    format!(
                                        "cancel before resize did not confirm terminal: {wait_err}"
                                    ),
                                );
                                upsert_plan_logged(state, plan.clone(), "resize_wait_err").await;
                                return plan.armed_exit_order_ids;
                            }
                            Ok(_) => {}
                        }
                        plan.exit_revision = plan.exit_revision.saturating_add(1);
                        plan.primary_exit_order_id = None;
                        plan.armed_exit_order_ids.clear();
                        plan.exit_covered_qty = FixedDecimal::ZERO;
                        upsert_plan_logged(state, plan.clone(), "resize_cancel_confirmed").await;

                        let fresh_positions = match plugin.list_positions().await {
                            Ok(p) => p,
                            Err(pos_err) => {
                                mark_plan_retry_pending(
                                    state,
                                    &mut plan,
                                    format!("list_positions after resize cancel failed: {pos_err}"),
                                );
                                upsert_plan_logged(state, plan.clone(), "resize_pos_err").await;
                                return plan.armed_exit_order_ids;
                            }
                        };
                        let fresh_live_qty =
                            live_abs_qty_for_side(&fresh_positions, &plan.symbol, plan.entry_side);
                        if !fresh_live_qty.is_positive() {
                            return complete_or_defer_zero_position(
                                state,
                                plan,
                                entry_still_open,
                                false,
                                "resize_fallback_zero_live",
                            )
                            .await;
                        }
                        let fresh_open_orders = match plugin
                            .list_orders(&OrderFilter {
                                status: Some("open".to_string()),
                                limit: Some(250),
                                symbols: vec![plan.symbol.clone()],
                            })
                            .await
                        {
                            Ok(mut o) => {
                                o.retain(|ord| {
                                    ord.id != active.id
                                        && ord.parent_order_id.as_deref()
                                            != Some(active.id.as_str())
                                });
                                o
                            }
                            Err(ord_err) => {
                                mark_plan_retry_pending(
                                    state,
                                    &mut plan,
                                    format!("list_orders after resize cancel failed: {ord_err}"),
                                );
                                upsert_plan_logged(state, plan.clone(), "resize_fresh_orders_err")
                                    .await;
                                return plan.armed_exit_order_ids;
                            }
                        };
                        positions = fresh_positions;
                        live_qty = fresh_live_qty;
                        all_orders = fresh_open_orders;
                        target_exit_qty = target_exit_qty.min_val(fresh_live_qty);
                    }
                }
            } else {
                // Broker does not support native replace_order (or downsize target reached 0 due to
                // other open closing orders) -> verified cancel + optional re-submit in Step 8.
                if let Err(cancel_err) = plugin.cancel_order(&active.id).await {
                    mark_plan_retry_pending(
                        state,
                        &mut plan,
                        format!("cancel before resize failed: {cancel_err}"),
                    );
                    upsert_plan_logged(state, plan.clone(), "nonrep_resize_cancel_err").await;
                    return plan.armed_exit_order_ids;
                }
                match wait_for_order_terminal(plugin.as_ref(), &active.id, &plan.symbol).await {
                    Ok(Some(found))
                        if found.status == OrderStatus::Filled
                            || found.filled_qty.is_positive() =>
                    {
                        return abort_rearm_on_cancel_fill(
                            state,
                            plan,
                            &found,
                            "nonrep_resize_cancel_filled",
                        )
                        .await;
                    }
                    Err(wait_err) => {
                        mark_plan_retry_pending(
                            state,
                            &mut plan,
                            format!("cancel before resize did not confirm terminal: {wait_err}"),
                        );
                        upsert_plan_logged(state, plan.clone(), "nonrep_resize_wait_err").await;
                        return plan.armed_exit_order_ids;
                    }
                    Ok(_) => {}
                }
                plan.exit_revision = plan.exit_revision.saturating_add(1);
                plan.primary_exit_order_id = None;
                plan.armed_exit_order_ids.clear();
                plan.exit_covered_qty = FixedDecimal::ZERO;
                upsert_plan_logged(state, plan.clone(), "nonrep_resize_cancel_confirmed").await;

                let fresh_positions = match plugin.list_positions().await {
                    Ok(p) => p,
                    Err(pos_err) => {
                        mark_plan_retry_pending(
                            state,
                            &mut plan,
                            format!("list_positions after resize cancel failed: {pos_err}"),
                        );
                        upsert_plan_logged(state, plan.clone(), "nonrep_resize_pos_err").await;
                        return plan.armed_exit_order_ids;
                    }
                };
                let fresh_live_qty =
                    live_abs_qty_for_side(&fresh_positions, &plan.symbol, plan.entry_side);
                if !fresh_live_qty.is_positive() {
                    return complete_or_defer_zero_position(
                        state,
                        plan,
                        entry_still_open,
                        false,
                        "nonrep_resize_zero_live",
                    )
                    .await;
                }
                let fresh_open_orders = match plugin
                    .list_orders(&OrderFilter {
                        status: Some("open".to_string()),
                        limit: Some(250),
                        symbols: vec![plan.symbol.clone()],
                    })
                    .await
                {
                    Ok(mut o) => {
                        o.retain(|ord| {
                            ord.id != active.id
                                && ord.parent_order_id.as_deref() != Some(active.id.as_str())
                        });
                        o
                    }
                    Err(ord_err) => {
                        mark_plan_retry_pending(
                            state,
                            &mut plan,
                            format!("list_orders after resize cancel failed: {ord_err}"),
                        );
                        upsert_plan_logged(state, plan.clone(), "nonrep_resize_fresh_orders_err")
                            .await;
                        return plan.armed_exit_order_ids;
                    }
                };
                positions = fresh_positions;
                live_qty = fresh_live_qty;
                all_orders = fresh_open_orders;
                target_exit_qty = target_exit_qty.min_val(fresh_live_qty);
            }
        } else {
            // Already cleanly covered by active resting exit!
            // If a protective Limit stop (`exit_sl_*` with auto-limit, no explicit user stop_loss_limit_price)
            // lags behind the live mark (`mark < resting_limit` for long, `mark > resting_limit` for short),
            // >= 30s cooldown elapsed, and session matches, step limit toward the live mark.
            let in_flight_pending = is_in_flight_pending_status(&active.raw_status)
                || plan.pending_stop_replace_cid.is_some()
                || plan.pending_resize_replace_cid.is_some();
            if (plan.software_stop_triggered || active.client_order_id.starts_with("exit_sl_"))
                && !active.client_order_id.starts_with("exit_tp_")
                && !in_flight_pending
                && active.order_type == OrderType::Limit
                && plan.stop_loss_limit_price.is_none()
                && plugin_meta.capabilities.supports_order_replace
                && is_stop_reprice_due(&plan)
            {
                if let (Some(resting_limit), Some(mark)) = (
                    active.limit_price.filter(|p| p.is_positive()),
                    live_pos
                        .map(|p| p.current_price)
                        .filter(|p| p.is_positive()),
                ) {
                    let should_reprice = match plan.entry_side {
                        OrderSide::Buy => mark < resting_limit,
                        OrderSide::Sell => mark > resting_limit,
                    };
                    if should_reprice {
                        let session_ready = matches!(
                            evaluate_software_stop_session(
                                state,
                                plugin,
                                &plan,
                                remaining_covered,
                                Some(mark),
                            )
                            .await,
                            SoftwareStopSessionCheck::Ready {
                                use_extended_hours_stop,
                                ..
                            } if plan.asset_class == AssetClass::UsOption
                                || use_extended_hours_stop == active.extended_hours
                        );
                        if session_ready {
                            let replace_rev = plan.exit_revision.saturating_add(1);
                            let replace_cid = deterministic_gateway_exit_client_order_id(
                                plan.idempotency_key(),
                                "sl",
                                replace_rev,
                            );
                            plan.pending_stop_replace_cid = Some(replace_cid.clone());
                            upsert_plan_logged(state, plan.clone(), "stop_reprice_pending_cid")
                                .await;
                            let replace_req = ReplaceOrderRequest {
                                plugin_id: Some(plan.plugin_id.clone()),
                                limit_price: Some(mark),
                                client_order_id: Some(replace_cid.clone()),
                                ..Default::default()
                            };
                            match plugin.replace_order(&active.id, &replace_req).await {
                                Ok(replaced) => {
                                    plan.last_stop_reprice_at_utc = Some(Utc::now().to_rfc3339());
                                    let ids = adopt_replaced_exit_order(
                                        state,
                                        &mut plan,
                                        &replaced,
                                        replace_rev,
                                        remaining_covered,
                                        true,
                                    )
                                    .await;
                                    info!(
                                        plan_id = %plan.plan_id,
                                        symbol = %plan.symbol,
                                        exit_order_id = %replaced.id,
                                        old_limit = %resting_limit,
                                        new_limit = %mark,
                                        "repriced resting software stop limit toward live mark"
                                    );
                                    return ids;
                                }
                                Err(e) => {
                                    plan.last_stop_reprice_at_utc = Some(Utc::now().to_rfc3339());
                                    if let FailedReplaceOutcome::Adopted(ids) =
                                        reconcile_failed_replace(
                                            state,
                                            plugin,
                                            &mut plan,
                                            &active.id,
                                            PendingReplaceMeta {
                                                replace_cid: &replace_cid,
                                                replace_rev,
                                                fallback_qty: remaining_covered,
                                                is_software_stop: true,
                                            },
                                        )
                                        .await
                                    {
                                        return ids;
                                    }
                                    upsert_plan_logged(state, plan.clone(), "stop_reprice_err")
                                        .await;
                                    warn!(
                                        plan_id = %plan.plan_id,
                                        symbol = %plan.symbol,
                                        exit_order_id = %active.id,
                                        error = %state.scrub_error_text(&e.to_string()),
                                        "software stop mark-reprice failed; retaining recovery state"
                                    );
                                    return plan.armed_exit_order_ids;
                                }
                            }
                        }
                    }
                }
            }
            plan.armed_exit_order_ids = collect_order_and_leg_ids(&active);
            plan.exit_covered_qty = remaining_covered;
            if awaiting_canceled_tp_terminal {
                // Preserve RetryPending backoff/error while an already-canceled TP finishes going terminal.
                upsert_plan_logged(state, plan.clone(), "awaiting_canceled_tp").await;
                return plan.armed_exit_order_ids;
            }
            plan.retry_count = 0;
            plan.next_retry_at_utc = None;
            plan.last_error = None;
            plan.status = if entry_is_incomplete(&plan) {
                GatewayExitPlanStatus::PartiallyArmed
            } else {
                GatewayExitPlanStatus::Armed
            };
            upsert_plan_logged(state, plan.clone(), "active_exit_confirmed").await;
            return plan.armed_exit_order_ids;
        }
    } else if let Some(prev_id) = plan.primary_exit_order_id.clone() {
        // Previously tracked exit order is no longer open.
        // - If it EXPIRED (e.g. option DAY limit expired at 16:00 ET / done_for_day) or was
        //   broker-rejected, bump revision and re-arm at next regular open!
        // - If it was EXPLICITLY CANCELED (e.g. AI cancel-before-close), do NOT fight the caller;
        //   mark the plan Canceled cleanly (unless `raw_status == "replaced"`).
        let prev_order = find_order_recursive(&all_orders, &prev_id);
        match prev_order.map(|o| o.status) {
            Some(OrderStatus::Canceled) => {
                if let Some(done_ids) = handle_canceled_primary_exit(
                    state,
                    plugin,
                    &mut plan,
                    prev_order,
                    entry_still_open,
                    live_qty,
                    &mut target_exit_qty,
                )
                .await
                {
                    return done_ids;
                }
            }
            Some(OrderStatus::Expired | OrderStatus::Rejected) | None => {
                if let Some(prev) = prev_order {
                    if prev.filled_qty.is_positive() {
                        record_exit_fill(&mut plan, &prev.id, prev.filled_qty);
                        let rem = remaining_unexited_plan_qty(&plan, live_qty);
                        if !rem.is_positive() {
                            return complete_or_defer_zero_position(
                                state,
                                plan,
                                entry_still_open,
                                true,
                                "prev_expired_partial_done",
                            )
                            .await;
                        }
                        target_exit_qty = target_exit_qty.min_val(rem);
                    }
                }
                plan.exit_revision = plan.exit_revision.saturating_add(1);
                plan.primary_exit_order_id = None;
                plan.armed_exit_order_ids.clear();
                plan.exit_covered_qty = FixedDecimal::ZERO;
            }
            Some(OrderStatus::Filled) => {
                // Subtract the prior exit's filled qty before deciding whether uncovered plan qty remains!
                if let Some(prev) = prev_order {
                    let filled = if prev.filled_qty.is_positive() {
                        prev.filled_qty
                    } else {
                        prev.qty.unwrap_or(FixedDecimal::ZERO)
                    };
                    record_exit_fill(&mut plan, &prev.id, filled);
                }
                let rem = remaining_unexited_plan_qty(&plan, live_qty);
                if !rem.is_positive() {
                    return complete_or_defer_zero_position(
                        state,
                        plan,
                        entry_still_open,
                        true,
                        "prev_exit_filled_done",
                    )
                    .await;
                }
                target_exit_qty = floor_option_qty(&plan.asset_class, rem.min_val(available_live_qty));
                plan.exit_revision = plan.exit_revision.saturating_add(1);
                plan.primary_exit_order_id = None;
                plan.armed_exit_order_ids.clear();
                plan.exit_covered_qty = FixedDecimal::ZERO;
            }
            _ => {}
        }
    }

    // 7. For options, ensure options regular trading hours are currently open before placing/re-arming!
    if plan.asset_class == AssetClass::UsOption
        && (state.config.enforce_market_hours || plugin.has_explicit_clock_override())
    {
        match plugin.get_clock().await {
            Ok(clock) if clock.can_trade_options && clock.is_open => {}
            Ok(clock) => {
                debug!(
                    plan_id = %plan.plan_id,
                    symbol = %plan.symbol,
                    session_phase = %clock.session_phase,
                    "deferring option exit arm/re-arm until regular options market open"
                );
                plan.status = if entry_is_incomplete(&plan) {
                    GatewayExitPlanStatus::PartiallyArmed
                } else {
                    GatewayExitPlanStatus::Armed
                };
                plan.armed_exit_order_ids.clear();
                plan.exit_covered_qty = FixedDecimal::ZERO;
                upsert_plan_logged(state, plan, "option_market_closed_defer").await;
                return Vec::new();
            }
            Err(e) => {
                mark_plan_retry_pending(state, &mut plan, format!("get_clock failed: {e}"));
                upsert_plan_logged(state, plan.clone(), "option_clock_err").await;
                return plan.armed_exit_order_ids;
            }
        }
    }

    // 8. Recompute deterministic client_order_id and double-check broker (fail-closed) before submitting!
    let submit_cid = deterministic_gateway_exit_client_order_id(
        plan.idempotency_key(),
        exit_cid_kind(&plan),
        plan.exit_revision,
    );
    match plugin.get_order_by_client_id(&submit_cid).await {
        Ok(Some(existing)) => {
            if !existing.status.is_terminal() {
                plan.primary_exit_order_id = Some(existing.id.clone());
                plan.armed_exit_order_ids = collect_order_and_leg_ids(&existing);
                plan.exit_covered_qty = existing.qty.unwrap_or(target_exit_qty);
                plan.retry_count = 0;
                plan.next_retry_at_utc = None;
                plan.last_error = None;
                plan.status = if entry_is_incomplete(&plan) {
                    GatewayExitPlanStatus::PartiallyArmed
                } else {
                    GatewayExitPlanStatus::Armed
                };
                upsert_plan_logged(state, plan.clone(), "pre_submit_adopt_existing").await;
                return plan.armed_exit_order_ids;
            }
            if existing.status == OrderStatus::Filled || existing.filled_qty.is_positive() {
                let filled = if existing.filled_qty.is_positive() {
                    existing.filled_qty
                } else {
                    existing.qty.unwrap_or(FixedDecimal::ZERO)
                };
                record_exit_fill(&mut plan, &existing.id, filled);
                if !remaining_unexited_plan_qty(&plan, live_qty).is_positive() {
                    return complete_or_defer_zero_position(
                        state,
                        plan,
                        entry_still_open,
                        true,
                        "pre_submit_existing_filled_done",
                    )
                    .await;
                }
            }
            plan.exit_revision = plan.exit_revision.saturating_add(1);
            plan.primary_exit_order_id = None;
            plan.armed_exit_order_ids.clear();
            plan.exit_covered_qty = FixedDecimal::ZERO;
            mark_plan_retry_pending(
                state,
                &mut plan,
                format!(
                    "pre-submit lookup found terminal {:?} order {} under {submit_cid}; deferring retry on next revision",
                    existing.status, existing.id
                ),
            );
            upsert_plan_logged(state, plan.clone(), "pre_submit_existing_terminal").await;
            return plan.armed_exit_order_ids;
        }
        Ok(None) | Err(GatewayError::NotFound(_)) => {}
        Err(e) => {
            mark_plan_retry_pending(
                state,
                &mut plan,
                format!("get_order_by_client_id({submit_cid}) failed before submit: {e}"),
            );
            upsert_plan_logged(state, plan.clone(), "pre_submit_cid_probe_err").await;
            return plan.armed_exit_order_ids;
        }
    }

    // Re-check cross-owner open closing coverage right before submitting (excluding `submit_cid`
    // and any order just canceled in Step 6).
    let pre_submit_unrelated =
        unrelated_open_closing_qty_for_plan(&plan, &all_orders, None, Some(&submit_cid));
    let pre_submit_available = floor_option_qty(
        &plan.asset_class,
        live_qty
            .checked_sub(pre_submit_unrelated)
            .unwrap_or(FixedDecimal::ZERO),
    );
    target_exit_qty = floor_option_qty(
        &plan.asset_class,
        target_exit_qty
            .min_val(pre_submit_available)
            .min_val(remaining_unexited_plan_qty(&plan, live_qty)),
    );
    if !target_exit_qty.is_positive() {
        plan.exit_covered_qty = FixedDecimal::ZERO;
        plan.retry_count = 0;
        plan.next_retry_at_utc = None;
        plan.last_error = Some(
            "position already covered by existing open closing order(s); skipping duplicate exit"
                .to_string(),
        );
        plan.status = if entry_is_incomplete(&plan) {
            GatewayExitPlanStatus::PartiallyArmed
        } else {
            GatewayExitPlanStatus::Armed
        };
        upsert_plan_logged(state, plan.clone(), "step8_covered_by_unrelated").await;
        return plan.armed_exit_order_ids;
    }

    let live_mark_price = live_position_for_side(&positions, &plan.symbol, plan.entry_side)
        .map(|p| p.current_price)
        .filter(|p| p.is_positive());
    let exit_req = if plan.software_stop_triggered {
        let stop_limit_preview = plan.stop_loss_limit_price.or(live_mark_price);
        let (use_extended_hours_stop, force_limit_order) = match evaluate_software_stop_session(
            state,
            plugin,
            &plan,
            target_exit_qty,
            stop_limit_preview,
        )
        .await
        {
            SoftwareStopSessionCheck::Ready {
                use_extended_hours_stop,
                force_limit_order,
            } => (use_extended_hours_stop, force_limit_order),
            SoftwareStopSessionCheck::DeferClosed { reason } => {
                debug!(
                    plan_id = %plan.plan_id,
                    symbol = %plan.symbol,
                    reason = %reason,
                    "deferring protective software stop until tradable session"
                );
                plan.status = if entry_is_incomplete(&plan) {
                    GatewayExitPlanStatus::PartiallyArmed
                } else {
                    GatewayExitPlanStatus::Armed
                };
                plan.armed_exit_order_ids.clear();
                plan.exit_covered_qty = FixedDecimal::ZERO;
                upsert_plan_logged(state, plan, "step8_software_stop_closed").await;
                return Vec::new();
            }
            SoftwareStopSessionCheck::ClockUnavailableRetry { reason } => {
                mark_plan_retry_pending(state, &mut plan, reason);
                upsert_plan_logged(state, plan.clone(), "step8_software_stop_clock_err").await;
                return plan.armed_exit_order_ids;
            }
        };
        let Some(req) = build_software_stop_order_request(
            &plan,
            target_exit_qty,
            submit_cid.clone(),
            live_mark_price,
            use_extended_hours_stop,
            force_limit_order,
        ) else {
            mark_plan_retry_pending(
                state,
                &mut plan,
                "software stop limit order requires stop_loss_limit_price or positive live mark"
                    .to_string(),
            );
            upsert_plan_logged(state, plan.clone(), "step8_software_stop_no_limit").await;
            return plan.armed_exit_order_ids;
        };
        req
    } else {
        let Some(req) = build_exit_order_request(
            &plan,
            target_exit_qty,
            submit_cid.clone(),
            plugin_meta.capabilities.supports_oco_orders,
            live_mark_price,
        ) else {
            plan.status = GatewayExitPlanStatus::Completed;
            upsert_plan_logged(state, plan, "step8_no_exit_legs").await;
            return Vec::new();
        };
        req
    };

    let wire_exit = match plugin.customize_wire_order(&exit_req) {
        Ok(w) => w,
        Err(e) => {
            mark_plan_retry_pending(
                state,
                &mut plan,
                format!("customize_wire_order for exit failed: {e}"),
            );
            upsert_plan_logged(state, plan.clone(), "step8_customize_err").await;
            return plan.armed_exit_order_ids;
        }
    };

    match plugin.submit_order(&wire_exit).await {
        Ok(placed) => {
            state.seen_fills.lock().await.track_order_id(&placed.id);
            let is_rearm = plan.exit_revision > 1;
            plan.primary_exit_order_id = Some(placed.id.clone());
            plan.armed_exit_order_ids = collect_order_and_leg_ids(&placed);
            plan.exit_covered_qty = target_exit_qty;
            if plan.software_stop_triggered {
                plan.last_stop_reprice_at_utc = Some(Utc::now().to_rfc3339());
            }
            plan.retry_count = 0;
            plan.next_retry_at_utc = None;
            plan.last_error = None;
            plan.alerted_retry_failure = false;
            apply_placed_exit_status(&mut plan, &placed, target_exit_qty);
            upsert_plan_logged(state, plan.clone(), "step8_submit_ok").await;

            state.emit_alert(
                TradeAlertKind::OrderSubmitted,
                &plan.plugin_id,
                Some(plan.symbol.clone()),
                Some(placed.client_order_id.clone()),
                Some(placed.id.clone()),
                None,
                format!(
                    "[gateway_exit_{}] {} {} qty={} @ tp={} sl={}",
                    if is_rearm { "rearmed" } else { "armed" },
                    placed.side.as_str(),
                    plan.symbol,
                    target_exit_qty,
                    plan.take_profit_price
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "none".to_string()),
                    plan.stop_loss_price
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "none".to_string()),
                ),
            );
            info!(
                plan_id = %plan.plan_id,
                symbol = %plan.symbol,
                exit_order_id = %placed.id,
                qty = %target_exit_qty,
                revision = plan.exit_revision,
                "gateway armed resting exit order"
            );
            plan.armed_exit_order_ids
        }
        Err(err) => {
            // CRITICAL: On ambiguous timeout / 5xx error, probe broker `get_order_by_client_id`
            // immediately so if the broker actually accepted the order we adopt it instead of duplicating!
            // Never adopt terminal Canceled/Rejected/Expired orders as `Armed`.
            match plugin.get_order_by_client_id(&submit_cid).await {
                Ok(Some(adopted))
                    if !matches!(
                        adopted.status,
                        OrderStatus::Canceled | OrderStatus::Rejected | OrderStatus::Expired
                    ) =>
                {
                    state.seen_fills.lock().await.track_order_id(&adopted.id);
                    plan.primary_exit_order_id = Some(adopted.id.clone());
                    plan.armed_exit_order_ids = collect_order_and_leg_ids(&adopted);
                    plan.exit_covered_qty = adopted.qty.unwrap_or(target_exit_qty);
                    if plan.software_stop_triggered {
                        plan.last_stop_reprice_at_utc = Some(Utc::now().to_rfc3339());
                    }
                    plan.retry_count = 0;
                    plan.next_retry_at_utc = None;
                    plan.last_error = None;
                    apply_placed_exit_status(&mut plan, &adopted, target_exit_qty);
                    upsert_plan_logged(state, plan.clone(), "step8_submit_err_adopted").await;
                    info!(
                        plan_id = %plan.plan_id,
                        symbol = %plan.symbol,
                        adopted_order_id = %adopted.id,
                        client_order_id = %submit_cid,
                        "adopted exit order after ambiguous broker error (zero duplicate exit)"
                    );
                    return plan.armed_exit_order_ids;
                }
                Ok(Some(terminal)) => {
                    if terminal.filled_qty.is_positive() {
                        record_exit_fill(&mut plan, &terminal.id, terminal.filled_qty);
                    }
                    plan.exit_revision = plan.exit_revision.saturating_add(1);
                    plan.primary_exit_order_id = None;
                    plan.armed_exit_order_ids.clear();
                    plan.exit_covered_qty = FixedDecimal::ZERO;
                    mark_plan_retry_pending(
                        state,
                        &mut plan,
                        format!(
                            "exit submit failed ({err}); lookup returned terminal {:?} order {} under {submit_cid}",
                            terminal.status, terminal.id
                        ),
                    );
                    upsert_plan_logged(state, plan.clone(), "step8_submit_err_terminal_lookup")
                        .await;
                    return plan.armed_exit_order_ids;
                }
                Ok(None) | Err(_) => {}
            }

            mark_plan_retry_pending(state, &mut plan, format!("exit submit failed: {err}"));
            upsert_plan_logged(state, plan.clone(), "step8_submit_err_retry").await;
            warn!(
                plan_id = %plan.plan_id,
                symbol = %plan.symbol,
                retry_count = plan.retry_count,
                error = %state.scrub_error_text(&err.to_string()),
                "gateway exit order placement failed; scheduled retry with backoff"
            );
            plan.armed_exit_order_ids
        }
    }
}

/// Trigger gateway-owned exit arming when a fill event arrives, populating
/// `event.armed_exit_order_ids` before signed callback dispatch.
pub async fn arm_exit_on_fill_event(
    state: &GatewayState,
    plugin: &Arc<dyn BrokerPlugin>,
    event: &mut OrderFillCallbackEvent,
) {
    let event_side = match event.side.trim().to_ascii_lowercase().as_str() {
        "buy" => OrderSide::Buy,
        "sell" | "sell_short" | "sell_short_exempt" => OrderSide::Sell,
        _ => return,
    };
    let plan = {
        let store = state.exit_plans.lock().await;
        store.find_by_entry(&event.plugin_id, &event.order_id, &event.client_order_id)
    };
    let Some(plan) = plan else {
        return;
    };
    if plan.entry_side != event_side {
        return;
    }
    let filled_hint = FixedDecimal::from_str_rounded(&event.filled_qty)
        .ok()
        .filter(|q| q.is_positive());
    let armed_ids = arm_or_upsize_exit_for_plan(state, plugin, &plan.plan_id, filled_hint).await;
    if !armed_ids.is_empty() {
        event.armed_exit_order_ids = armed_ids;
    }
}

/// Reconcile ALL active write-ahead exit plans for `plugin` (called on startup after container
/// restart and on every fast watcher tick to drive retries, partial-fill recovery, software stops,
/// and next-open multi-day option re-arming).
pub async fn reconcile_exit_plans_for_plugin(state: &GatewayState, plugin: &Arc<dyn BrokerPlugin>) {
    let plugin_id = plugin.metadata().id;
    let active_plans = {
        let store = state.exit_plans.lock().await;
        store.list_active_for_plugin(&plugin_id)
    };
    for plan in active_plans {
        let _ = arm_or_upsize_exit_for_plan(state, plugin, &plan.plan_id, None).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn deterministic_client_order_id_is_stable_and_broker_safe() {
        let a = deterministic_gateway_exit_client_order_id("ord-1234567890", "tp", 1);
        let b = deterministic_gateway_exit_client_order_id("ord-1234567890", "tp", 1);
        let c = deterministic_gateway_exit_client_order_id("ord-1234567890", "tp", 2);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with("exit_tp_"));
        assert!(a.len() <= 48);
        assert!(gateway_core::validate_client_order_id(&a).is_ok());
    }

    #[test]
    fn corrupt_pending_exit_plans_file_is_quarantined_cleanly() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(PENDING_EXIT_PLANS_FILE_NAME);
        fs::write(&path, b"{ truncated corrupt json").unwrap();

        let (store, quarantined) = GatewayExitPlanStore::open_or_quarantine(dir.path());
        assert!(store.list_all().is_empty());
        let qpath = quarantined.expect("corrupt file should be quarantined");
        assert!(qpath.exists());
        assert!(!path.exists());
        assert!(qpath
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("pending_exit_plans.json.corrupt."));
    }
}
