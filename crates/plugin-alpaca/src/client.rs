//! Async native Alpaca Trading API v2 client implementing [`BrokerPlugin`] by delegating
//! HTTP transport, authentication, error redaction, and endpoint calls to [`alpaca_markets::AlpacaClient`].

use crate::bracket_recovery::{
    backfill_parent_order_ids, collect_orphan_bracket_symbols, collect_recovered_bracket_legs,
    is_raw_bracket_parent_wire, scan_open_order_tree, symbol_needs_crowding_retry, OpenOrderScan,
    CLOSED_BRACKET_RECOVERY_LIMIT, CLOSED_BRACKET_SYMBOL_CHUNK,
};
use crate::config::{to_alpaca_env, AlpacaPluginConfig};
use crate::wire::{
    build_alpaca_create_order_wire, build_alpaca_replace_order_wire, map_alpaca_account,
    map_alpaca_asset, map_alpaca_clock, map_alpaca_fills, map_alpaca_order, map_alpaca_positions,
    to_alpaca_wire_symbol, validate_alpaca_broker_order,
};
use alpaca_markets::{
    is_real_alpaca_host, AlpacaClient, AlpacaClientConfig, AlpacaError, ListFillActivitiesParams,
    ListOrdersParams, QueryOrderStatus, Quote, Snapshot, ALPACA_DATA_BASE_URL,
};
use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use gateway_core::{
    canonicalize_symbol, current_us_market_clock, is_occ_option_symbol, redact_secrets, Account,
    Asset, AssetClass, Fill, FillFilter, FixedDecimal, GatewayError, HealthStatus, LiveQuote,
    MarketClock, Order, OrderFilter, OrderRequest, PluginCapabilities, Position,
    ReplaceOrderRequest, ScheduleMode, SecretString,
};
use gateway_plugin_sdk::{
    BrokerPlugin, CredentialFieldSpec, PluginMetadata, PluginTransport, TradeUpdatesStreamSpec,
    PLUGIN_PROTOCOL_VERSION,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Instant;

/// Built-in Alpaca Trading API v2 plugin backed by [`alpaca_markets::AlpacaClient`].
pub struct AlpacaPlugin {
    config: AlpacaPluginConfig,
    base_url: String,
    client: AlpacaClient,
}

impl fmt::Debug for AlpacaPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlpacaPlugin")
            .field("config", &self.config)
            .field("base_url", &self.base_url)
            .finish()
    }
}

fn parse_non_transient_4xx(msg: &str) -> Option<u16> {
    let rest = msg.strip_prefix("HTTP ")?;
    let code_str = rest.split_whitespace().next()?;
    let code = code_str.parse::<u16>().ok()?;
    if (400..500).contains(&code) && !matches!(code, 408 | 429) {
        Some(code)
    } else {
        None
    }
}

fn map_alpaca_error(err: AlpacaError, secrets: &[&str]) -> GatewayError {
    match err {
        AlpacaError::Auth(m) => GatewayError::Auth(redact_secrets(&m, secrets)),
        AlpacaError::LiveExecutionLocked(m) => {
            GatewayError::LiveExecutionLocked(redact_secrets(&m, secrets))
        }
        AlpacaError::InvalidEndpoint(m) => {
            GatewayError::InvalidEndpoint(redact_secrets(&m, secrets))
        }
        AlpacaError::Validation(m) => GatewayError::Validation(redact_secrets(&m, secrets)),
        AlpacaError::NotFound(m) => GatewayError::NotFound(redact_secrets(&m, secrets)),
        AlpacaError::Parse(m) => GatewayError::Parse(redact_secrets(&m, secrets)),
        AlpacaError::RateLimited { message, .. } => {
            GatewayError::Unavailable(redact_secrets(&message, secrets))
        }
        AlpacaError::OrderRejected { status, message } => GatewayError::OrderRejected {
            status,
            message: redact_secrets(&message, secrets),
        },
        AlpacaError::Http(m) => {
            let clean = redact_secrets(&m, secrets);
            if let Some(status) = parse_non_transient_4xx(&clean) {
                GatewayError::OrderRejected {
                    status,
                    message: clean,
                }
            } else {
                GatewayError::Unavailable(clean)
            }
        }
    }
}

/// A single timestamp covers both the selected price and any attached book.
const MAX_BOOK_SKEW: chrono::Duration = chrono::Duration::seconds(30);

// Some live clients sample time before both daily stats and quote reads.
// Each GET can take four 30s attempts with three 5s backoffs. Retain
// spread evidence through both budgets plus clock and processing margin.
// Price validity and the five-minute refresh horizon remain unchanged.
const READ_BUDGET_SECS: i64 = 4 * 30 + 3 * 5;
const BOOK_RETENTION_SECS: i64 = 900 + 2 * READ_BUDGET_SECS + 30;
const BOOK_MAX_AGE: chrono::Duration = chrono::Duration::seconds(300);

fn current_mark(q: &LiveQuote, now: DateTime<Utc>) -> bool {
    parse_quote_ts(q.timestamp_utc.as_deref()).is_some_and(|t| t <= now && now - t <= BOOK_MAX_AGE)
}

fn insert_newer_quote(
    out: &mut BTreeMap<String, LiveQuote>,
    candidate: LiveQuote,
    now: DateTime<Utc>,
) {
    let Some(at) = parse_quote_ts(candidate.timestamp_utc.as_deref()) else {
        return;
    };
    if at > now
        || out.get(&candidate.symbol).is_some_and(|old| {
            !is_newer_quote_timestamp(
                candidate.timestamp_utc.as_deref(),
                old.timestamp_utc.as_deref(),
            )
        })
    {
        return;
    }
    out.insert(candidate.symbol.clone(), candidate);
}

fn positive_fixed(v: f64) -> Option<FixedDecimal> {
    FixedDecimal::from_f64_checked(v)
        .ok()
        .filter(|p| p.is_positive())
}

fn parse_quote_ts(raw: Option<&str>) -> Option<DateTime<Utc>> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

/// Compare two optional RFC 3339 quote timestamps chronologically rather than lexicographically
/// (so varying fractional-second widths and timezone offsets compare accurately).
pub fn is_newer_quote_timestamp(candidate: Option<&str>, existing: Option<&str>) -> bool {
    match (parse_quote_ts(candidate), parse_quote_ts(existing)) {
        (Some(c), Some(e)) => c > e,
        (Some(_), None) => true,
        (None, Some(_)) | (None, None) => false,
    }
}

fn midpoint_price(
    bid_price: Option<FixedDecimal>,
    ask_price: Option<FixedDecimal>,
) -> Option<FixedDecimal> {
    let two = FixedDecimal::from_i64(2).unwrap();
    match (bid_price, ask_price) {
        (Some(b), Some(a)) if a >= b => b.checked_add(a).and_then(|s| s.checked_div(two)).ok(),
        _ => None,
    }
}

fn map_alpaca_quote(canon: String, q: Quote) -> Option<LiveQuote> {
    let bid_price = positive_fixed(q.bid_price);
    let ask_price = positive_fixed(q.ask_price);
    let timestamp_utc = Some(q.timestamp.to_rfc3339_opts(SecondsFormat::AutoSi, true));
    // A crossed book must reach the execution veto without becoming a midpoint.
    bid_price.zip(ask_price)?;
    let last_price = midpoint_price(bid_price, ask_price);
    Some(LiveQuote {
        symbol: canon,
        bid_price,
        ask_price,
        last_price,
        timestamp_utc,
    })
}

fn map_alpaca_snapshot(canon: String, snap: Snapshot) -> Option<LiveQuote> {
    let now = Utc::now();
    let quote_ts = snap
        .latest_quote
        .as_ref()
        .map(|q| q.timestamp)
        .filter(|t| *t <= now);
    let trade_ts = snap.latest_trade.as_ref().map(|t| t.timestamp);
    let bid = snap.latest_quote.as_ref().and_then(|q| positive_fixed(q.bid_price));
    let ask = snap.latest_quote.as_ref().and_then(|q| positive_fixed(q.ask_price));
    let midpoint = midpoint_price(bid, ask);
    let trade_price = snap
        .latest_trade
        .as_ref()
        .and_then(|t| positive_fixed(t.price));
    let minute_close = snap
        .minute_bar
        .as_ref()
        .and_then(|b| positive_fixed(b.close));
    let daily_close = snap
        .daily_bar
        .as_ref()
        .and_then(|b| positive_fixed(b.close));

    // Keep each candidate price paired with its own observation time. A newer bar or
    // an unusable quote cannot refresh an older trade. Prefer the trade on ties.
    let trade = trade_price.zip(trade_ts).filter(|(_, t)| *t <= now);
    let newest = [
        daily_close.zip(snap.daily_bar.as_ref().map(|b| b.timestamp)),
        minute_close.zip(snap.minute_bar.as_ref().map(|b| b.timestamp)),
        midpoint.zip(quote_ts),
        trade,
    ]
    .into_iter()
    .flatten()
    .filter(|(_, time)| *time <= now)
    .max_by_key(|(_, time)| *time)?;
    // Preserve a recent execution as the fallback when the spread is wide.
    let priced = trade
        .filter(|(_, t)| newest.1 - *t <= MAX_BOOK_SKEW && now - *t <= BOOK_MAX_AGE)
        .unwrap_or(newest);
    let last_price = Some(priced.0);

    // Preserve a timely crossed book so consumers can explicitly reject it.
    let (bid_price, ask_price) = if bid.is_some() && ask.is_some()
        && quote_ts.is_some_and(|q| (priced.1 - q).abs() <= MAX_BOOK_SKEW)
    {
        (bid, ask)
    } else {
        (None, None)
    };

    // A combined quote must never appear newer than its oldest component.
    let at = if bid_price.is_some() {
        quote_ts.map_or(priced.1, |t| t.min(priced.1))
    } else {
        priced.1
    };
    Some(LiveQuote {
        symbol: canon,
        bid_price,
        ask_price,
        last_price,
        timestamp_utc: Some(at.to_rfc3339_opts(SecondsFormat::AutoSi, true)),
    })
}

impl AlpacaPlugin {
    pub fn new(config: AlpacaPluginConfig) -> Result<Self, GatewayError> {
        let base_url = config.validate()?;
        let data_base_url = if is_real_alpaca_host(&base_url) {
            ALPACA_DATA_BASE_URL.to_string()
        } else {
            base_url.clone()
        };
        let creds = config
            .credentials
            .to_alpaca_credentials(config.environment)?;
        let secrets = [
            config.credentials.api_key(),
            config.credentials.api_secret(),
        ];
        let mut alpaca_cfg = AlpacaClientConfig::for_environment(
            to_alpaca_env(config.environment),
            creds,
            config.environment.is_live(),
        );
        alpaca_cfg.trading_base_url = base_url.clone();
        alpaca_cfg.data_base_url = data_base_url;
        alpaca_cfg.allow_loopback_http = config.allow_loopback_http;
        alpaca_cfg.connect_timeout = config.connect_timeout;
        alpaca_cfg.request_timeout = config.request_timeout;

        let client = AlpacaClient::new(alpaca_cfg).map_err(|e| map_alpaca_error(e, &secrets))?;
        Ok(Self {
            config,
            base_url,
            client,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn data_base_url(&self) -> String {
        self.client.data_base_url().to_string()
    }

    fn secrets(&self) -> [&str; 2] {
        [
            self.config.credentials.api_key(),
            self.config.credentials.api_secret(),
        ]
    }

    async fn fetch_alpaca_quotes_chunk(
        &self,
        symbols: &[String],
        feed: Option<&str>,
    ) -> BTreeMap<String, LiveQuote> {
        let mut out = BTreeMap::new();
        let refs: Vec<&str> = symbols.iter().map(String::as_str).collect();
        if let Ok(snapshots) = self.client.get_stock_snapshots(&refs, feed).await {
            for (sym, snap) in snapshots {
                let canon = canonicalize_symbol(&sym);
                if !symbols.contains(&canon) {
                    continue;
                }
                if let Some(live) = map_alpaca_snapshot(canon, snap) {
                    insert_newer_quote(&mut out, live, Utc::now());
                }
            }
        }
        let now = Utc::now();
        let pending: Vec<&str> = symbols
            .iter()
            .filter(|s| out.get(s.as_str()).is_none_or(|q| !current_mark(q, now)))
            .map(String::as_str)
            .collect();
        if !pending.is_empty() {
            if let Ok(quotes) = self.client.get_stock_latest_quotes(&pending, feed).await {
                for (sym, q) in quotes {
                    let canon = canonicalize_symbol(&sym);
                    if !pending.contains(&canon.as_str()) {
                        continue;
                    }
                    if let Some(live) = map_alpaca_quote(canon, q) {
                        insert_newer_quote(&mut out, live, Utc::now());
                    }
                }
            }
        }
        out
    }
    async fn fetch_closed_bracket_batch(
        &self,
        symbols: &[String],
        orders: &mut Vec<Order>,
        scan: &mut OpenOrderScan,
        parent_backfills: &mut BTreeMap<String, String>,
    ) -> Result<usize, GatewayError> {
        let secrets = self.secrets();
        let closed_params = ListOrdersParams {
            status: QueryOrderStatus::Closed,
            limit: CLOSED_BRACKET_RECOVERY_LIMIT,
            after: None,
            until: None,
            direction: Some("desc".to_string()),
            nested: true,
            symbols: symbols.to_vec(),
        };
        let raw_closed = self
            .client
            .list_orders(&closed_params)
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        let raw_len = raw_closed.len();
        let closed_parents = raw_closed
            .into_iter()
            .filter(is_raw_bracket_parent_wire)
            .map(|w| map_alpaca_order(w, &self.config.plugin_id))
            .collect::<Result<Vec<_>, _>>()?;
        orders.extend(collect_recovered_bracket_legs(
            closed_parents,
            scan,
            parent_backfills,
        ));
        Ok(raw_len)
    }

    /// Recover active `held` bracket legs that Alpaca omits from `GET /v2/orders?status=open`
    /// once the entry parent order has reached `filled` and moved under `status=closed`.
    async fn recover_held_bracket_legs(&self, orders: &mut Vec<Order>) -> Result<(), GatewayError> {
        let mut scan = OpenOrderScan::default();
        for ord in orders.iter() {
            scan_open_order_tree(ord, false, &mut scan);
        }
        let orphan_syms = collect_orphan_bracket_symbols(&scan);
        if orphan_syms.is_empty() {
            return Ok(());
        }

        let mut parent_backfills = BTreeMap::new();
        for chunk in orphan_syms.chunks(CLOSED_BRACKET_SYMBOL_CHUNK) {
            let raw_len = self
                .fetch_closed_bracket_batch(chunk, orders, &mut scan, &mut parent_backfills)
                .await?;
            // If a multi-symbol page hit the 500-order cap, retry any symbol whose detached legs
            // remain uncovered individually so one high-churn ticker cannot crowd out siblings or
            // second brackets on the same symbol.
            if raw_len >= usize::from(CLOSED_BRACKET_RECOVERY_LIMIT) && chunk.len() > 1 {
                for sym in chunk {
                    if symbol_needs_crowding_retry(&scan, sym) {
                        self.fetch_closed_bracket_batch(
                            std::slice::from_ref(sym),
                            orders,
                            &mut scan,
                            &mut parent_backfills,
                        )
                        .await?;
                    }
                }
            }
        }
        if !parent_backfills.is_empty() {
            for ord in orders.iter_mut() {
                backfill_parent_order_ids(ord, &parent_backfills);
            }
        }
        Ok(())
    }
}

#[async_trait]
impl BrokerPlugin for AlpacaPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: self.config.plugin_id.clone(),
            name: "Alpaca Trading API v2".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            transport: PluginTransport::Builtin,
            environment: self.config.environment,
            description: "Built-in Alpaca Paper/Live Trading API v2 plugin with PK*/AK* pinning and canonical BRK.B normalization".to_string(),
            capabilities: PluginCapabilities {
                supports_paper: true,
                supports_live: true,
                supports_equities: true,
                supports_options: true,
                supports_fractional: true,
                supports_extended_hours: true,
                supports_bracket_orders: true,
                supports_oco_orders: true,
                supports_order_replace: true,
            },
            credential_fields: vec![
                CredentialFieldSpec {
                    name: "api_key".to_string(),
                    label: "Alpaca API Key ID (PK* paper / AK* live)".to_string(),
                    required: true,
                    secret: true,
                    placeholder: "PK... or AK...".to_string(),
                },
                CredentialFieldSpec {
                    name: "api_secret".to_string(),
                    label: "Alpaca Secret Key".to_string(),
                    required: true,
                    secret: true,
                    placeholder: "Alpaca secret key".to_string(),
                },
            ],
        }
    }

    fn format_symbol(&self, symbol: &str, asset_class: Option<&AssetClass>) -> String {
        to_alpaca_wire_symbol(symbol, asset_class)
    }

    fn validate_broker_order(
        &self,
        request: &OrderRequest,
        account: &Account,
        asset: Option<&Asset>,
    ) -> Result<OrderRequest, GatewayError> {
        self.config
            .live_locks
            .validate(self.config.environment, self.config.environment)?;
        validate_alpaca_broker_order(request, account, asset)
    }

    async fn health(&self) -> Result<HealthStatus, GatewayError> {
        let start = Instant::now();
        let acct = self.get_account().await?;
        Ok(HealthStatus {
            ok: true,
            plugin_id: self.config.plugin_id.clone(),
            environment: self.config.environment,
            message: format!(
                "Alpaca {} account {} active",
                self.config.environment.as_str(),
                acct.account_label
            ),
            latency_ms: Some(start.elapsed().as_millis() as u64),
        })
    }

    async fn get_clock(&self) -> Result<MarketClock, GatewayError> {
        let secrets = self.secrets();
        let wire = self
            .client
            .get_clock()
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        map_alpaca_clock(wire)
    }

    async fn get_latest_quotes(&self, symbols: &[String]) -> Result<Vec<LiveQuote>, GatewayError> {
        let mut canon_syms: Vec<String> = Vec::new();
        let mut seen = BTreeSet::new();
        for raw in symbols {
            let canon = canonicalize_symbol(raw);
            if canon.is_empty() || is_occ_option_symbol(&canon) {
                continue;
            }
            if seen.insert(canon.clone()) {
                canon_syms.push(canon);
            }
        }
        if canon_syms.is_empty() {
            return Ok(Vec::new());
        }

        let is_overnight =
            current_us_market_clock(ScheduleMode::Mode23_5).session_phase == "overnight";
        let mut merged = BTreeMap::new();
        for chunk in canon_syms.chunks(25) {
            let mut chunk_quotes = self.fetch_alpaca_quotes_chunk(chunk, None).await;
            if is_overnight {
                // Best-effort Blue Ocean ATS overnight feed merge when available on the account.
                let boats_quotes = self.fetch_alpaca_quotes_chunk(chunk, Some("boats")).await;
                for (sym, bq) in boats_quotes {
                    let replace = match chunk_quotes.get(&sym) {
                        None => true,
                        Some(existing) => is_newer_quote_timestamp(
                            bq.timestamp_utc.as_deref(),
                            existing.timestamp_utc.as_deref(),
                        ),
                    };
                    if replace {
                        chunk_quotes.insert(sym, bq);
                    }
                }
            }
            if chunk_quotes.is_empty() {
                return Err(GatewayError::Unavailable("no usable prices from snapshot or quote reads".into()));
            }
            merged.extend(chunk_quotes);
        }
        let now = Utc::now();
        for quote in merged.values_mut() {
            if parse_quote_ts(quote.timestamp_utc.as_deref())
                .is_none_or(|at| (now - at).num_seconds() > BOOK_RETENTION_SECS)
            {
                quote.bid_price = None;
                quote.ask_price = None;
            }
        }
        Ok(merged.into_values().collect())
    }

    async fn get_account(&self) -> Result<Account, GatewayError> {
        let secrets = self.secrets();
        let wire = self
            .client
            .get_account()
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        map_alpaca_account(
            wire,
            &self.config.plugin_id,
            self.config.environment,
            &self.base_url,
        )
    }

    async fn list_positions(&self) -> Result<Vec<Position>, GatewayError> {
        let secrets = self.secrets();
        let raw = self
            .client
            .list_positions()
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        map_alpaca_positions(raw)
    }

    async fn list_orders(&self, filter: &OrderFilter) -> Result<Vec<Order>, GatewayError> {
        let status = match filter
            .status
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("open") => QueryOrderStatus::Open,
            Some("closed") => QueryOrderStatus::Closed,
            _ => QueryOrderStatus::All,
        };
        let params = ListOrdersParams {
            status,
            limit: filter.limit.unwrap_or(500).clamp(1, 500) as u16,
            after: None,
            until: None,
            direction: Some("desc".to_string()),
            nested: true,
            symbols: filter.symbols.clone(),
        };
        let secrets = self.secrets();
        let raw = self
            .client
            .list_orders(&params)
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        let mut orders: Vec<Order> = raw
            .into_iter()
            .map(|w| map_alpaca_order(w, &self.config.plugin_id))
            .collect::<Result<Vec<_>, _>>()?;
        if status == QueryOrderStatus::Open {
            self.recover_held_bracket_legs(&mut orders).await?;
        }
        Ok(orders)
    }

    async fn list_fills(&self, filter: &FillFilter) -> Result<Vec<Fill>, GatewayError> {
        const MAX_FILL_PAGES: usize = 5;
        const ALPACA_MAX_FILL_PAGE_SIZE: usize = 100;

        let requested_limit = filter.limit.unwrap_or(100).max(1);
        let has_symbol_filter = filter
            .symbol
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let per_page = if has_symbol_filter {
            ALPACA_MAX_FILL_PAGE_SIZE
        } else {
            requested_limit.min(ALPACA_MAX_FILL_PAGE_SIZE)
        };
        let secrets = self.secrets();
        let mut collected: Vec<Fill> = Vec::new();
        let mut seen_ids: BTreeSet<String> = BTreeSet::new();
        let mut page_token: Option<String> = None;

        for _ in 0..MAX_FILL_PAGES {
            let params = ListFillActivitiesParams {
                direction: Some("desc".to_string()),
                page_size: Some(per_page as u16),
                page_token: page_token.clone(),
                ..ListFillActivitiesParams::default()
            };
            let raw = self
                .client
                .list_fill_activities(&params)
                .await
                .map_err(|e| map_alpaca_error(e, &secrets))?;
            let raw_len = raw.len();
            let next_token = raw
                .last()
                .map(|a| a.id.trim().to_string())
                .filter(|s| !s.is_empty());
            let mapped = map_alpaca_fills(raw, &self.config.plugin_id, filter.symbol.as_deref())?;
            for fill in mapped {
                if fill.id.trim().is_empty() || seen_ids.insert(fill.id.clone()) {
                    collected.push(fill);
                    if collected.len() >= requested_limit {
                        collected.truncate(requested_limit);
                        return Ok(collected);
                    }
                }
            }
            if raw_len < per_page || next_token.is_none() || next_token == page_token {
                break;
            }
            page_token = next_token;
        }
        collected.truncate(requested_limit);
        Ok(collected)
    }

    async fn get_asset(&self, symbol: &str) -> Result<Asset, GatewayError> {
        let wire_sym = to_alpaca_wire_symbol(symbol, None);
        if wire_sym.is_empty() {
            return Err(GatewayError::Validation(
                "symbol must not be empty".to_string(),
            ));
        }
        let secrets = self.secrets();
        let wire = self
            .client
            .get_asset(&wire_sym)
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        Ok(map_alpaca_asset(wire))
    }

    async fn submit_order(&self, request: &OrderRequest) -> Result<Order, GatewayError> {
        self.config
            .live_locks
            .validate(self.config.environment, self.config.environment)?;
        let payload = build_alpaca_create_order_wire(request);
        let secrets = self.secrets();
        let wire = self
            .client
            .submit_order(&payload)
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        map_alpaca_order(wire, &self.config.plugin_id)
    }

    async fn cancel_order(&self, order_id: &str) -> Result<(), GatewayError> {
        let clean = order_id.trim();
        if clean.is_empty() {
            return Err(GatewayError::Validation(
                "order_id must not be empty".to_string(),
            ));
        }
        let secrets = self.secrets();
        self.client
            .cancel_order(clean)
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))
    }

    async fn replace_order(
        &self,
        order_id: &str,
        request: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError> {
        self.config
            .live_locks
            .validate(self.config.environment, self.config.environment)?;
        let clean = order_id.trim();
        if clean.is_empty() {
            return Err(GatewayError::Validation(
                "order_id must not be empty".to_string(),
            ));
        }
        let payload = build_alpaca_replace_order_wire(request);
        let secrets = self.secrets();
        let wire = self
            .client
            .replace_order(clean, &payload)
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        map_alpaca_order(wire, &self.config.plugin_id)
    }

    async fn get_order(&self, order_id: &str) -> Result<Option<Order>, GatewayError> {
        let clean = order_id.trim();
        if clean.is_empty() {
            return Ok(None);
        }
        let secrets = self.secrets();
        match self.client.get_order(clean).await {
            Ok(wire) => Ok(Some(map_alpaca_order(wire, &self.config.plugin_id)?)),
            Err(AlpacaError::NotFound(_)) => Ok(None),
            Err(other) => Err(map_alpaca_error(other, &secrets)),
        }
    }

    async fn get_order_by_client_id(
        &self,
        client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError> {
        let clean = client_order_id.trim();
        if clean.is_empty() {
            return Err(GatewayError::Validation(
                "client_order_id must not be empty".to_string(),
            ));
        }
        let secrets = self.secrets();
        match self.client.get_order_by_client_id(clean).await {
            Ok(wire) => Ok(Some(map_alpaca_order(wire, &self.config.plugin_id)?)),
            Err(AlpacaError::NotFound(_)) => Ok(None),
            Err(other) => Err(map_alpaca_error(other, &secrets)),
        }
    }

    fn trade_updates_stream(&self) -> Option<TradeUpdatesStreamSpec> {
        let base = self.base_url.trim_end_matches('/');
        let ws_url = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}/stream")
        } else {
            let rest = base.strip_prefix("http://")?;
            format!("ws://{rest}/stream")
        };
        Some(TradeUpdatesStreamSpec::Alpaca {
            plugin_id: self.config.plugin_id.clone(),
            ws_url,
            api_key: SecretString::new(self.config.credentials.api_key()),
            api_secret: SecretString::new(self.config.credentials.api_secret()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_alpaca_errors_and_redacts_secrets() {
        let key_canary = "PKTESTKEY00000000";
        let sec_canary = "example-alpaca-val-0000";
        let secrets = [key_canary, sec_canary];
        let err = map_alpaca_error(
            AlpacaError::Auth(format!("bad key {key_canary} / {sec_canary}")),
            &secrets,
        );
        assert!(matches!(err, GatewayError::Auth(_)));
        let msg = err.to_string();
        assert!(!msg.contains(key_canary));
        assert!(!msg.contains(sec_canary));

        assert!(matches!(
            map_alpaca_error(
                AlpacaError::RateLimited {
                    retry_after_secs: Some(5),
                    message: "HTTP 429 rate limited".to_string(),
                },
                &secrets,
            ),
            GatewayError::Unavailable(_)
        ));
        assert!(matches!(
            map_alpaca_error(AlpacaError::Http("HTTP 408 timeout".to_string()), &secrets),
            GatewayError::Unavailable(_)
        ));
        assert!(matches!(
            map_alpaca_error(AlpacaError::Http("HTTP 503 upstream".to_string()), &secrets),
            GatewayError::Unavailable(_)
        ));
        assert!(matches!(
            map_alpaca_error(
                AlpacaError::Http("HTTP 422 on GET /v2/orders: invalid".to_string()),
                &secrets
            ),
            GatewayError::OrderRejected { status: 422, .. }
        ));
    }

    #[test]
    fn compares_quote_timestamps_as_utc_datetime_not_lexicographically() {
        // Lexicographically 'Z' (90) > '.' (46), so string compare wrongly treated .5Z as older than Z.
        assert!(is_newer_quote_timestamp(
            Some("2026-12-23T20:00:00.5Z"),
            Some("2026-12-23T20:00:00Z")
        ));
        assert!(!is_newer_quote_timestamp(
            Some("2026-12-23T20:00:00Z"),
            Some("2026-12-23T20:00:00.5Z")
        ));
        // Timezone offset: 15:00:01-05:00 == 20:00:01Z > 20:00:00Z.
        assert!(is_newer_quote_timestamp(
            Some("2026-12-23T15:00:01-05:00"),
            Some("2026-12-23T20:00:00Z")
        ));
        // Varying fractional precision: .2Z > .123456Z.
        assert!(is_newer_quote_timestamp(
            Some("2026-12-23T20:00:00.2Z"),
            Some("2026-12-23T20:00:00.123456Z")
        ));
        // Equal instants with different representations.
        assert!(!is_newer_quote_timestamp(
            Some("2026-12-23T15:00:00-05:00"),
            Some("2026-12-23T20:00:00.000Z")
        ));
        // Missing/invalid existing yields true for valid candidate; invalid candidate never replaces valid.
        assert!(is_newer_quote_timestamp(Some("2026-12-23T20:00:00Z"), None));
        assert!(!is_newer_quote_timestamp(Some("not-a-timestamp"), Some("2026-12-23T20:00:00Z")));
    }
}
