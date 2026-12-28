//! Background broker fill watcher & signed programmatic fill callback dispatcher.
//!
//! Responsibilities:
//! 1. Proactively detects broker order fills across ALL registered broker plugins:
//!    - Real-time Alpaca WebSocket `trade_updates` stream when an Alpaca plugin is active.
//!    - Bounded fallback polling via `plugin.list_fills` + `plugin.list_orders` every
//!      `QUANT_GATEWAY_FILL_POLL_INTERVAL_SECS` (default `10s`) covering Robinhood, PaperSim,
//!      external Protobuf plugins, and Alpaca reconnect gaps.
//! 2. Deduplicates fill events durably by `fill_id` (`vault_dir/seen_fill_ids.json`, `0600` atomic)
//!    with safe startup priming so historical fills from prior sessions are NOT replayed as new
//!    entries, while orders still open at startup or submitted after startup are tracked.
//! 3. Validates callback URLs strictly against SSRF (allowing loopback, single-label internal
//!    container/service hosts, explicit allowlist, and HTTPS while rejecting IMDS, link-local,
//!    unspecified IPs, userinfo, fragments, and HTTP redirects via `Policy::none()`).
//! 4. Dispatches typed [`OrderFillCallbackEvent`] JSON payloads signed with HMAC-SHA256
//!    (`X-Gateway-Timestamp` + `X-Gateway-Signature: sha256=<hex>` using `TRADE_GATEWAY_AUTH_TOKEN`)
//!    with bounded exponential-backoff retry.

use crate::exit_arming::{
    arm_exit_on_fill_event, quarantine_corrupt_file, reconcile_exit_plans_for_plugin,
};
use crate::state::GatewayState;
use base64::Engine as _;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use gateway_core::vault::{atomic_write_0600_file, read_non_symlink_file};
use gateway_core::{
    canonical_symbol_eq, canonicalize_symbol, is_occ_option_symbol, AssetClass, Fill, FillFilter,
    FixedDecimal, GatewayError, Order, OrderClass, OrderFillCallbackEvent, OrderFilter, OrderSide,
    OrderStatus, TradeAlertKind,
};
use gateway_plugin_sdk::{BrokerPlugin, TradeUpdatesStreamSpec};
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tracing::{debug, info, warn};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_FILL_POLL_INTERVAL_SECS: u64 = 10;
pub const MAX_SEEN_FILL_IDS: usize = 10_000;
pub const MAX_TRACKED_ORDER_IDS: usize = MAX_SEEN_FILL_IDS;
pub const MAX_CALLBACK_FILL_DELIVERY_ROUNDS: u32 = 5;
pub const DEFAULT_CALLBACK_RETRY_ATTEMPTS: usize = 4;
pub const DEFAULT_CALLBACK_RETRY_BASE_MS: u64 = 250;
pub const HEADER_GATEWAY_TIMESTAMP: &str = "X-Gateway-Timestamp";
pub const HEADER_GATEWAY_SIGNATURE: &str = "X-Gateway-Signature";

const SEEN_FILLS_FILE_NAME: &str = "seen_fill_ids.json";
const REGISTERED_CALLBACKS_FILE_NAME: &str = "fill_callbacks.json";

/// Validate a fill callback URL fail-closed against SSRF, IMDS, credential injection, and redirects.
///
/// Permits:
/// - `https://` URLs targeting non-IMDS, non-link-local, non-unspecified hosts
/// - `http://` URLs targeting loopback (`localhost`, `127.0.0.1`, `[::1]`)
/// - `http://` URLs targeting single-label RFC-1123 internal container/service hostnames
///   (e.g. `http://quant-agent:8787/v1/callbacks/order-filled`)
/// - `http://` URLs whose hostname appears in `extra_allowed_hosts`
///
/// Always rejects IMDS (`169.254.0.0/16`, `fe80::/10`, `fd00:c1::a9fe:a9fe`, `fd00:ec2::254`,
/// `metadata`, `*.internal`), unspecified IPs (`0.0.0.0`, `::`), embedded userinfo, fragments,
/// and non-http(s) schemes.
pub fn validate_fill_callback_url(
    raw: &str,
    extra_allowed_hosts: &[String],
) -> Result<String, GatewayError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(GatewayError::Validation(
            "callback_url must not be empty".to_string(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| GatewayError::Validation(format!("invalid callback_url: {e}")))?;

    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(GatewayError::Validation(format!(
            "callback_url must use http:// or https:// (got {scheme:?})"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(GatewayError::Validation(
            "callback_url must not contain embedded userinfo credentials".to_string(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(GatewayError::Validation(
            "callback_url must not contain URL fragments".to_string(),
        ));
    }
    let raw_host = parsed
        .host_str()
        .ok_or_else(|| GatewayError::Validation("callback_url missing host".to_string()))?;
    let host = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err(GatewayError::Validation(
            "callback_url host must not be empty".to_string(),
        ));
    }

    // Unconditionally block metadata / IMDS hostnames across ALL schemes & allowlists.
    if host == "metadata"
        || host == "metadata.internal"
        || host.ends_with(".internal")
        || host.starts_with("metadata.")
    {
        return Err(GatewayError::Validation(format!(
            "callback_url host {host:?} is blocked (cloud metadata / internal IMDS endpoint)"
        )));
    }

    let allowlist_norm: HashSet<String> = extra_allowed_hosts
        .iter()
        .map(|h| {
            h.trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.')
                .to_ascii_lowercase()
        })
        .filter(|h| !h.is_empty())
        .collect();

    if let Ok(ip) = host.parse::<IpAddr>() {
        validate_ip_not_imds_or_unspec(ip)?;
        if scheme == "http" && !ip.is_loopback() && !allowlist_norm.contains(&host) {
            return Err(GatewayError::Validation(format!(
                "plaintext http:// callback_url to non-loopback IP {host:?} is rejected; use https:// or allowlist explicitly"
            )));
        }
        return Ok(parsed.to_string());
    }

    if scheme == "http" {
        let is_loopback_name = host == "localhost" || host.ends_with(".localhost");
        let is_allowlisted = allowlist_norm.contains(&host);
        let is_single_label_service = !host.contains('.')
            && !host.contains(':')
            && is_valid_rfc1123_label(&host);
        if !is_loopback_name && !is_allowlisted && !is_single_label_service {
            return Err(GatewayError::Validation(format!(
                "plaintext http:// callback_url host {host:?} is not loopback, single-label internal service, or allowlisted"
            )));
        }
    }

    Ok(parsed.to_string())
}

fn validate_ip_not_imds_or_unspec(ip: IpAddr) -> Result<(), GatewayError> {
    match ip {
        IpAddr::V4(v4) => validate_ipv4_not_blocked(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return validate_ipv4_not_blocked(mapped);
            }
            if v6.is_unspecified() || v6.is_multicast() {
                return Err(GatewayError::Validation(format!(
                    "callback_url IPv6 {v6} is unspecified or multicast"
                )));
            }
            // fe80::/10 link-local
            let seg0 = v6.segments()[0];
            if (seg0 & 0xffc0) == 0xfe80 {
                return Err(GatewayError::Validation(format!(
                    "callback_url IPv6 {v6} is link-local"
                )));
            }
            // Cloud IMDS IPv6 addresses (OCI fd00:c1::a9fe:a9fe, AWS fd00:ec2::254)
            let imds_v6_oci = Ipv6Addr::new(0xfd00, 0x00c1, 0, 0, 0, 0, 0xa9fe, 0xa9fe);
            let imds_v6_aws = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
            if v6 == imds_v6_oci || v6 == imds_v6_aws {
                return Err(GatewayError::Validation(format!(
                    "callback_url IPv6 {v6} is blocked (cloud metadata / IMDS)"
                )));
            }
            Ok(())
        }
    }
}

fn validate_ipv4_not_blocked(v4: Ipv4Addr) -> Result<(), GatewayError> {
    if v4.is_unspecified()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
    {
        return Err(GatewayError::Validation(format!(
            "callback_url IPv4 {v4} is blocked (IMDS / link-local / unspecified / multicast)"
        )));
    }
    Ok(())
}

fn is_valid_rfc1123_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Compute `X-Gateway-Signature` (`sha256=<lowercase hex>`) over `"{timestamp_secs}.{body}"`.
pub fn sign_fill_callback_payload(secret: &str, timestamp_secs: i64, body: &[u8]) -> String {
    let trimmed = secret.trim();
    let mut mac =
        HmacSha256::new_from_slice(trimmed.as_bytes()).expect("HMAC-SHA256 accepts any key length");
    let ts_str = timestamp_secs.to_string();
    mac.update(ts_str.as_bytes());
    mac.update(b".");
    mac.update(body);
    let sig_hex = hex::encode(mac.finalize().into_bytes());
    format!("sha256={sig_hex}")
}

/// Constant-time verification helper matching `sign_fill_callback_payload`.
pub fn verify_fill_callback_signature(
    secret: &str,
    timestamp_secs: i64,
    body: &[u8],
    signature_header: &str,
) -> bool {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return false;
    }
    let expected = sign_fill_callback_payload(trimmed, timestamp_secs, body);
    let provided = signature_header.trim();
    if expected.len() != provided.len() {
        return false;
    }
    bool::from(expected.as_bytes().ct_eq(provided.as_bytes()))
}

/// Durable bounded `fill_id` deduplication store (`0600` atomic JSON in `vault_dir`).
#[derive(Debug)]
pub struct SeenFillStore {
    path: PathBuf,
    primed_plugins: HashSet<String>,
    tracked_order_ids: HashSet<String>,
    tracked_order_queue: VecDeque<String>,
    seen_set: HashSet<String>,
    seen_queue: VecDeque<String>,
    /// Cumulative filled quantity watermark per `order_id` so instant-fill synthetic IDs,
    /// Alpaca WS `execution_id`s, and `/v2/account/activities/FILL` IDs for the SAME fill
    /// state never trigger duplicate callbacks, while larger partial fills still dispatch!
    order_fill_watermark: BTreeMap<String, FixedDecimal>,
    /// Currently dispatching `fill_id -> (order_id, parsed_filled_qty)` entries to avoid
    /// concurrent duplicate callbacks before `finish_event` commits `fill_id` as seen.
    in_flight_fills: HashMap<String, (String, Option<FixedDecimal>)>,
    /// Failed callback delivery round counts per `fill_id` for bounded retry across polls.
    failed_delivery_rounds: BTreeMap<String, u32>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedSeenFills {
    fill_ids: Vec<String>,
}

impl SeenFillStore {
    pub fn open(vault_dir: &Path) -> Self {
        Self::open_or_quarantine(vault_dir).0
    }

    pub fn open_or_quarantine(vault_dir: &Path) -> (Self, Option<PathBuf>) {
        let path = vault_dir.join(SEEN_FILLS_FILE_NAME);
        let mut seen_set = HashSet::new();
        let mut seen_queue = VecDeque::new();
        let mut quarantined = None;
        match read_non_symlink_file(&path, "seen fill IDs file") {
            Ok(Some(raw)) => match serde_json::from_str::<PersistedSeenFills>(&raw) {
                Ok(parsed) => {
                    for id in parsed.fill_ids {
                        let clean = id.trim().to_string();
                        if !clean.is_empty() && seen_set.insert(clean.clone()) {
                            seen_queue.push_back(clean);
                        }
                    }
                }
                Err(_) => {
                    quarantined = quarantine_corrupt_file(&path);
                }
            },
            Ok(None) => {}
            Err(_) => {
                quarantined = quarantine_corrupt_file(&path);
            }
        }
        while seen_queue.len() > MAX_SEEN_FILL_IDS {
            if let Some(evicted) = seen_queue.pop_front() {
                seen_set.remove(&evicted);
            }
        }
        (
            Self {
                path,
                primed_plugins: HashSet::new(),
                tracked_order_ids: HashSet::new(),
                tracked_order_queue: VecDeque::new(),
                seen_set,
                seen_queue,
                order_fill_watermark: BTreeMap::new(),
                in_flight_fills: HashMap::new(),
                failed_delivery_rounds: BTreeMap::new(),
            },
            quarantined,
        )
    }

    pub fn is_plugin_primed(&self, plugin_id: &str) -> bool {
        self.primed_plugins.contains(plugin_id)
    }

    /// Track an order ID submitted after startup or still open at startup so its fills always dispatch.
    /// Bounded to [`MAX_TRACKED_ORDER_IDS`] with FIFO eviction.
    pub fn track_order_id(&mut self, order_id: &str) {
        let clean = order_id.trim();
        if clean.is_empty() {
            return;
        }
        if self.tracked_order_ids.insert(clean.to_string()) {
            self.tracked_order_queue.push_back(clean.to_string());
            while self.tracked_order_queue.len() > MAX_TRACKED_ORDER_IDS {
                if let Some(evicted) = self.tracked_order_queue.pop_front() {
                    self.tracked_order_ids.remove(&evicted);
                }
            }
        }
    }

    pub fn tracked_order_count(&self) -> usize {
        self.tracked_order_ids.len()
    }

    pub fn is_order_tracked(&self, order_id: &str) -> bool {
        self.tracked_order_ids.contains(order_id.trim())
    }

    /// Prime historical fills on startup for `plugin_id`.
    ///
    /// Historical fills belonging to already-closed orders (not currently open and not submitted
    /// after startup) are marked seen without firing callbacks. Orders still open at startup are
    /// added to `tracked_order_ids` so subsequent fills on them DO trigger callbacks.
    pub fn prime_plugin(&mut self, plugin_id: &str, open_orders: &[Order], historical_fills: &[Fill]) {
        for ord in open_orders {
            if !ord.status.is_terminal() {
                self.track_order_id(&ord.id);
                for leg in &ord.legs {
                    if !leg.status.is_terminal() {
                        self.track_order_id(&leg.id);
                    }
                }
            }
        }
        let mut changed = false;
        for f in historical_fills {
            let clean = f.id.trim();
            if clean.is_empty() {
                continue;
            }
            // Record pre-existing fills (including already-completed historical partial fills on
            // open orders) so we do not replay them on startup, while any new fill_id on an open
            // order after startup remains unseen and dispatches immediately.
            if self.insert_inner(clean) {
                changed = true;
            }
        }
        self.primed_plugins.insert(plugin_id.to_string());
        if changed {
            self.persist_best_effort();
        }
    }

    /// Begin processing a fill event without permanently marking `fill_id` seen yet.
    ///
    /// Returns `Some(true)` on the first attempt, `Some(false)` on a retry round after a prior
    /// callback delivery failure, or `None` if already seen, superseded by an equal/larger
    /// cumulative fill watermark, or already in flight.
    pub fn begin_event(
        &mut self,
        order_id: &str,
        fill_id: &str,
        filled_qty: &str,
    ) -> Option<bool> {
        let clean_fill = fill_id.trim();
        if clean_fill.is_empty()
            || self.seen_set.contains(clean_fill)
            || self.in_flight_fills.contains_key(clean_fill)
        {
            return None;
        }
        let clean_ord = order_id.trim();
        let parsed_qty = FixedDecimal::from_str_rounded(filled_qty.trim())
            .ok()
            .filter(|q| q.is_positive());
        if !clean_ord.is_empty() {
            if let Some(qty) = parsed_qty {
                if let Some(prev_qty) = self.order_fill_watermark.get(clean_ord) {
                    if qty <= *prev_qty {
                        if self.insert_inner(clean_fill) {
                            self.persist_best_effort();
                        }
                        return None;
                    }
                }
                if self
                    .in_flight_fills
                    .values()
                    .any(|(ord, iq)| ord == clean_ord && iq.is_some_and(|q| qty <= q))
                {
                    return None;
                }
            }
        }
        let first_attempt = !self.failed_delivery_rounds.contains_key(clean_fill);
        self.in_flight_fills
            .insert(clean_fill.to_string(), (clean_ord.to_string(), parsed_qty));
        Some(first_attempt)
    }

    /// Release an in-flight fill marker without consuming a retry round (e.g. dispatch queue full).
    pub fn cancel_in_flight_event(&mut self, fill_id: &str) {
        self.in_flight_fills.remove(fill_id.trim());
    }

    /// Finalize an in-flight fill event after callback delivery completes.
    ///
    /// Marks `fill_id` seen when `delivered_ok` is `true`, or once
    /// [`MAX_CALLBACK_FILL_DELIVERY_ROUNDS`] failed rounds have elapsed. Returns `true` if the
    /// fill is now marked seen, or `false` if left unseen for retry on a subsequent poll.
    pub fn finish_event(
        &mut self,
        order_id: &str,
        fill_id: &str,
        filled_qty: &str,
        delivered_ok: bool,
    ) -> bool {
        let clean_fill = fill_id.trim();
        if clean_fill.is_empty() {
            return false;
        }
        self.in_flight_fills.remove(clean_fill);
        if delivered_ok {
            self.failed_delivery_rounds.remove(clean_fill);
            let _ = self.record_event_if_new(order_id, clean_fill, filled_qty);
            return true;
        }
        let rounds = self
            .failed_delivery_rounds
            .entry(clean_fill.to_string())
            .or_insert(0);
        *rounds = rounds.saturating_add(1);
        let current_rounds = *rounds;
        if self.failed_delivery_rounds.len() > MAX_SEEN_FILL_IDS {
            if let Some(first_key) = self.failed_delivery_rounds.keys().next().cloned() {
                if first_key != clean_fill {
                    self.failed_delivery_rounds.remove(&first_key);
                }
            }
        }
        if current_rounds >= MAX_CALLBACK_FILL_DELIVERY_ROUNDS {
            self.failed_delivery_rounds.remove(clean_fill);
            warn!(
                fill_id = %clean_fill,
                order_id = %order_id.trim(),
                rounds = current_rounds,
                "fill callback failed across maximum bounded delivery rounds; marking fill seen to stop unbounded retries"
            );
            let _ = self.record_event_if_new(order_id, clean_fill, filled_qty);
            return true;
        }
        false
    }

    /// Record `fill_id` if unseen AND (when `order_id` + positive cumulative `filled_qty` are
    /// present) not already superseded by an equal/larger cumulative fill watermark for the same
    /// order. Prevents duplicate callbacks when instant-fill (`instant-fill-*`), Alpaca WS
    /// (`execution_id`), and `list_fills` (`ts::uuid`) report distinct IDs for the same fill,
    /// while still dispatching every subsequent partial fill that increases cumulative qty!
    pub fn record_event_if_new(&mut self, order_id: &str, fill_id: &str, filled_qty: &str) -> bool {
        let clean_fill = fill_id.trim();
        if clean_fill.is_empty() {
            return false;
        }
        if self.seen_set.contains(clean_fill) {
            return false;
        }
        let clean_ord = order_id.trim();
        let parsed_qty = FixedDecimal::from_str_rounded(filled_qty.trim())
            .ok()
            .filter(|q| q.is_positive());
        if !clean_ord.is_empty() {
            if let Some(qty) = parsed_qty {
                if let Some(prev_qty) = self.order_fill_watermark.get(clean_ord) {
                    if qty <= *prev_qty {
                        // Still record this fill_id as seen so future polls skip it immediately.
                        if self.insert_inner(clean_fill) {
                            self.persist_best_effort();
                        }
                        return false;
                    }
                }
                self.order_fill_watermark.insert(clean_ord.to_string(), qty);
                if self.order_fill_watermark.len() > MAX_SEEN_FILL_IDS {
                    if let Some(first_key) = self.order_fill_watermark.keys().next().cloned() {
                        self.order_fill_watermark.remove(&first_key);
                    }
                }
            }
        }
        if !self.insert_inner(clean_fill) {
            return false;
        }
        self.persist_best_effort();
        true
    }

    /// Record `fill_id` if unseen, persisting durably. Returns `true` iff this fill is NEW.
    pub fn record_if_new(&mut self, fill_id: &str) -> bool {
        let clean = fill_id.trim();
        if clean.is_empty() {
            return false;
        }
        if !self.insert_inner(clean) {
            return false;
        }
        self.persist_best_effort();
        true
    }

    pub fn contains(&self, fill_id: &str) -> bool {
        self.seen_set.contains(fill_id.trim())
    }

    fn insert_inner(&mut self, clean: &str) -> bool {
        if !self.seen_set.insert(clean.to_string()) {
            return false;
        }
        self.seen_queue.push_back(clean.to_string());
        while self.seen_queue.len() > MAX_SEEN_FILL_IDS {
            if let Some(evicted) = self.seen_queue.pop_front() {
                self.seen_set.remove(&evicted);
            }
        }
        true
    }

    fn persist_best_effort(&self) {
        let payload = PersistedSeenFills {
            fill_ids: self.seen_queue.iter().cloned().collect(),
        };
        if let Ok(bytes) = serde_json::to_vec_pretty(&payload) {
            if let Err(e) = atomic_write_0600_file(&self.path, &bytes) {
                warn!(error = %e, "failed persisting seen_fill_ids.json");
            }
        }
    }
}

/// Persistent + runtime fill callback registration registry and delivery stats.
pub struct FillCallbackRegistry {
    persist_path: PathBuf,
    allowed_hosts: Vec<String>,
    urls: RwLock<Vec<String>>,
    dispatched_ok: AtomicU64,
    dispatched_failed: AtomicU64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedCallbacks {
    callback_urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FillCallbackStatus {
    pub callback_urls: Vec<String>,
    pub dispatched_ok: u64,
    pub dispatched_failed: u64,
}

impl FillCallbackRegistry {
    pub fn new(
        vault_dir: &Path,
        initial_urls: &[String],
        allowed_hosts: Vec<String>,
    ) -> Result<Self, GatewayError> {
        Ok(Self::new_with_quarantine(vault_dir, initial_urls, allowed_hosts)?.0)
    }

    pub fn new_with_quarantine(
        vault_dir: &Path,
        initial_urls: &[String],
        allowed_hosts: Vec<String>,
    ) -> Result<(Self, Option<PathBuf>), GatewayError> {
        let persist_path = vault_dir.join(REGISTERED_CALLBACKS_FILE_NAME);
        let mut urls: Vec<String> = Vec::new();
        for raw in initial_urls {
            let clean = raw.trim();
            if clean.is_empty() {
                continue;
            }
            let validated = validate_fill_callback_url(clean, &allowed_hosts)?;
            if !urls.contains(&validated) {
                urls.push(validated);
            }
        }
        let mut quarantined = None;
        match read_non_symlink_file(&persist_path, "fill callbacks file") {
            Ok(Some(raw)) => match serde_json::from_str::<PersistedCallbacks>(&raw) {
                Ok(persisted) => {
                    for raw_url in persisted.callback_urls {
                        if let Ok(validated) = validate_fill_callback_url(&raw_url, &allowed_hosts)
                        {
                            if !urls.contains(&validated) {
                                urls.push(validated);
                            }
                        }
                    }
                }
                Err(_) => {
                    quarantined = quarantine_corrupt_file(&persist_path);
                }
            },
            Ok(None) => {}
            Err(_) => {
                quarantined = quarantine_corrupt_file(&persist_path);
            }
        }
        Ok((
            Self {
                persist_path,
                allowed_hosts,
                urls: RwLock::new(urls),
                dispatched_ok: AtomicU64::new(0),
                dispatched_failed: AtomicU64::new(0),
            },
            quarantined,
        ))
    }

    pub fn register(&self, raw_url: &str) -> Result<String, GatewayError> {
        let validated = validate_fill_callback_url(raw_url, &self.allowed_hosts)?;
        let snapshot = {
            let mut g = self
                .urls
                .write()
                .map_err(|_| GatewayError::Vault("callback registry lock poisoned".into()))?;
            if !g.contains(&validated) {
                g.push(validated.clone());
            }
            g.clone()
        };
        let payload = PersistedCallbacks {
            callback_urls: snapshot,
        };
        if let Ok(bytes) = serde_json::to_vec_pretty(&payload) {
            let _ = atomic_write_0600_file(&self.persist_path, &bytes);
        }
        Ok(validated)
    }

    pub fn urls(&self) -> Vec<String> {
        self.urls
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn has_callbacks(&self) -> bool {
        self.urls.read().map(|g| !g.is_empty()).unwrap_or(false)
    }

    pub fn record_ok(&self) {
        self.dispatched_ok.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_failed(&self) {
        self.dispatched_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn status(&self) -> FillCallbackStatus {
        let sanitized_urls = self
            .urls()
            .into_iter()
            .map(|u| match Url::parse(&u) {
                Ok(mut parsed) => {
                    parsed.set_query(None);
                    parsed.to_string()
                }
                Err(_) => u,
            })
            .collect();
        FillCallbackStatus {
            callback_urls: sanitized_urls,
            dispatched_ok: self.dispatched_ok.load(Ordering::Relaxed),
            dispatched_failed: self.dispatched_failed.load(Ordering::Relaxed),
        }
    }
}

pub use gateway_plugin_sdk::find_order_recursive;

/// Determine whether a filled order already has active closing child legs on the broker
/// (e.g., native Alpaca bracket take-profit / stop-loss legs).
pub fn detect_active_child_legs(
    filled_order: Option<&Order>,
    order_id: &str,
    symbol: &str,
    side: OrderSide,
    all_orders: &[Order],
) -> bool {
    if let Some(ord) = filled_order {
        if ord.has_active_child_legs() {
            return true;
        }
    }
    let clean_order_id = order_id.trim();
    if clean_order_id.is_empty() {
        return false;
    }
    let _ = (symbol, side);
    for candidate in all_orders {
        if candidate.id != clean_order_id && !candidate.status.is_terminal() {
            let matches_parent = candidate.parent_order_id.as_deref() == Some(clean_order_id)
                || filled_order.is_some_and(|o| o.legs.iter().any(|l| l.id == candidate.id));
            if matches_parent {
                return true;
            }
        }
        for leg in &candidate.legs {
            if !leg.status.is_terminal()
                && leg.parent_order_id.as_deref() == Some(clean_order_id)
            {
                return true;
            }
        }
    }
    false
}

/// Build a canonical [`OrderFillCallbackEvent`] from a polled broker [`Fill`] and order context.
pub fn build_callback_event_from_fill(
    plugin_id: &str,
    fill: &Fill,
    all_orders: &[Order],
) -> OrderFillCallbackEvent {
    let matched = find_order_recursive(all_orders, &fill.order_id);
    let client_order_id = fill
        .client_order_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| matched.map(|o| o.client_order_id.clone()))
        .unwrap_or_default();
    let parent_order_id = matched.and_then(|o| o.parent_order_id.clone());
    let is_option = matched.is_some_and(|o| o.asset_class == AssetClass::UsOption)
        || is_occ_option_symbol(&fill.symbol);
    let asset_type = if is_option { "option" } else { "equity" }.to_string();
    let filled_avg_price = matched
        .and_then(|o| o.filled_avg_price)
        .unwrap_or(fill.price);
    let order_status = matched
        .map(|o| match o.status {
            OrderStatus::Filled => "filled".to_string(),
            OrderStatus::PartiallyFilled => "partially_filled".to_string(),
            _ => {
                if o.raw_status.trim().is_empty() {
                    "filled".to_string()
                } else {
                    o.raw_status.trim().to_ascii_lowercase()
                }
            }
        })
        .unwrap_or_else(|| "filled".to_string());
    let order_class = matched
        .map(|o| o.order_class.as_str().to_string())
        .unwrap_or_else(|| "simple".to_string());
    let has_active_child_legs = detect_active_child_legs(
        matched,
        &fill.order_id,
        &fill.symbol,
        fill.side,
        all_orders,
    );
    let occurred_at_utc = if fill.executed_at_utc.trim().is_empty() {
        Utc::now().to_rfc3339()
    } else {
        fill.executed_at_utc.clone()
    };

    let filled_qty = matched
        .map(|o| o.filled_qty)
        .filter(|q| q.is_positive())
        .unwrap_or(fill.qty);

    OrderFillCallbackEvent {
        fill_id: fill.id.clone(),
        order_id: fill.order_id.clone(),
        client_order_id,
        parent_order_id,
        plugin_id: plugin_id.to_string(),
        symbol: canonicalize_symbol(&fill.symbol),
        asset_type,
        side: fill.side.as_str().to_string(),
        filled_qty: filled_qty.to_string(),
        filled_avg_price: filled_avg_price.to_string(),
        order_status,
        order_class,
        has_active_child_legs,
        armed_exit_order_ids: Vec::new(),
        occurred_at_utc,
    }
}

/// Build an [`OrderFillCallbackEvent`] from an instant-fill [`Order`] returned by `submit_order`.
pub fn build_callback_event_from_instant_order(
    plugin_id: &str,
    order: &Order,
    recent_fills: &[Fill],
) -> OrderFillCallbackEvent {
    let matched_fill = recent_fills.iter().find(|f| f.order_id == order.id);
    let fill_id = matched_fill
        .map(|f| f.id.clone())
        .unwrap_or_else(|| format!("instant-fill-{}", order.id));
    let filled_qty = if order.filled_qty.is_positive() {
        order.filled_qty
    } else {
        matched_fill
            .map(|f| f.qty)
            .or(order.qty)
            .unwrap_or(FixedDecimal::ZERO)
    };
    let filled_avg_price = order
        .filled_avg_price
        .or_else(|| matched_fill.map(|f| f.price))
        .or(order.limit_price)
        .unwrap_or(FixedDecimal::ZERO);
    let asset_type = if order.asset_class == AssetClass::UsOption || is_occ_option_symbol(&order.symbol) {
        "option"
    } else {
        "equity"
    }
    .to_string();
    let order_status = match order.status {
        OrderStatus::Filled => "filled".to_string(),
        OrderStatus::PartiallyFilled => "partially_filled".to_string(),
        _ => order.raw_status.trim().to_ascii_lowercase(),
    };
    let occurred_at_utc = order
        .filled_at_utc
        .clone()
        .or_else(|| matched_fill.map(|f| f.executed_at_utc.clone()))
        .unwrap_or_else(|| Utc::now().to_rfc3339());

    OrderFillCallbackEvent {
        fill_id,
        order_id: order.id.clone(),
        client_order_id: order.client_order_id.clone(),
        parent_order_id: order.parent_order_id.clone(),
        plugin_id: plugin_id.to_string(),
        symbol: canonicalize_symbol(&order.symbol),
        asset_type,
        side: order.side.as_str().to_string(),
        filled_qty: filled_qty.to_string(),
        filled_avg_price: filled_avg_price.to_string(),
        order_status,
        order_class: order.order_class.as_str().to_string(),
        has_active_child_legs: order.has_active_child_legs(),
        armed_exit_order_ids: Vec::new(),
        occurred_at_utc,
    }
}

/// Dispatch one signed [`OrderFillCallbackEvent`] to a single URL with bounded exponential backoff.
pub async fn dispatch_signed_callback_to_url(
    http: &reqwest::Client,
    callback_url: &str,
    signing_secret: &str,
    event: &OrderFillCallbackEvent,
    max_attempts: usize,
    base_backoff: Duration,
) -> Result<(), String> {
    let signing_secret = signing_secret.trim();
    if signing_secret.is_empty() {
        return Err(
            "refusing unsigned fill callback dispatch: TRADE_GATEWAY_AUTH_TOKEN is not configured"
                .to_string(),
        );
    }
    let body = serde_json::to_vec(event)
        .map_err(|e| format!("failed serializing OrderFillCallbackEvent: {e}"))?;
    let attempts = max_attempts.max(1);

    let mut last_err = String::new();
    for attempt in 0..attempts {
        let ts = Utc::now().timestamp();
        let sig = sign_fill_callback_payload(signing_secret, ts, &body);
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            HEADER_GATEWAY_TIMESTAMP,
            HeaderValue::from_str(&ts.to_string()).map_err(|e| e.to_string())?,
        );
        headers.insert(
            HEADER_GATEWAY_SIGNATURE,
            HeaderValue::from_str(&sig).map_err(|e| e.to_string())?,
        );

        match http
            .post(callback_url)
            .headers(headers)
            .body(body.clone())
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    return Ok(());
                }
                if status.is_redirection() {
                    return Err(format!(
                        "fill callback rejected redirect response ({status}) from {callback_url}"
                    ));
                }
                let retryable = status.is_server_error()
                    || status.as_u16() == 408
                    || status.as_u16() == 429;
                last_err = format!("fill callback HTTP {status}");
                if !retryable {
                    return Err(last_err);
                }
            }
            Err(e) => {
                last_err = format!("fill callback transport error: {}", e.without_url());
            }
        }

        if attempt + 1 < attempts {
            let factor = 1u32.checked_shl(attempt as u32).unwrap_or(8);
            let sleep_dur = base_backoff.saturating_mul(factor).min(Duration::from_secs(10));
            tokio::time::sleep(sleep_dur).await;
        }
    }
    Err(last_err)
}

/// Parse an Alpaca WebSocket `trade_updates` JSON message into an [`OrderFillCallbackEvent`].
pub fn parse_alpaca_trade_update_event(
    plugin_id: &str,
    raw_json: &str,
) -> Option<OrderFillCallbackEvent> {
    let val: Value = serde_json::from_str(raw_json).ok()?;
    if val.get("stream").and_then(Value::as_str) != Some("trade_updates") {
        return None;
    }
    let data = val.get("data")?;
    let event_kind = data
        .get("event")
        .and_then(Value::as_str)?
        .trim()
        .to_ascii_lowercase();
    if event_kind != "fill" && event_kind != "partial_fill" {
        return None;
    }
    let order = data.get("order")?;
    let order_id = order.get("id").and_then(Value::as_str)?.trim().to_string();
    if order_id.is_empty() {
        return None;
    }
    let timestamp = data
        .get("timestamp")
        .and_then(Value::as_str)
        .or_else(|| order.get("filled_at").and_then(Value::as_str))
        .unwrap_or("")
        .trim()
        .to_string();
    let occurred_at_utc = if timestamp.is_empty() {
        Utc::now().to_rfc3339()
    } else {
        timestamp.clone()
    };
    let fill_id = data
        .get("execution_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("ws-{order_id}-{occurred_at_utc}"));
    let client_order_id = order
        .get("client_order_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let parent_order_id = order
        .get("parent_order_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let raw_symbol = order
        .get("symbol")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if raw_symbol.is_empty() {
        return None;
    }
    let symbol = canonicalize_symbol(raw_symbol);
    let asset_class_raw = order
        .get("asset_class")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let asset_type = if asset_class_raw == "us_option"
        || asset_class_raw == "option"
        || is_occ_option_symbol(&symbol)
    {
        "option"
    } else {
        "equity"
    }
    .to_string();
    let Some(side_raw) = order.get("side").and_then(Value::as_str) else {
        warn!(
            plugin_id = %plugin_id,
            order_id = %order_id,
            "ignoring Alpaca trade_updates event missing order.side"
        );
        return None;
    };
    let side = match side_raw.trim().to_ascii_lowercase().as_str() {
        "buy" => "buy",
        "sell" | "sell_short" | "sell_short_exempt" => "sell",
        other => {
            warn!(
                plugin_id = %plugin_id,
                order_id = %order_id,
                side = %other,
                "ignoring Alpaca trade_updates event with unknown order.side"
            );
            return None;
        }
    }
    .to_string();
    // Prefer cumulative `order.filled_qty` when positive so partial fills (e.g. 7/10 then 3/10)
    // report cumulative filled quantity `10` rather than only the last incremental chunk `3`!
    let order_cum_qty = order
        .get("filled_qty")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && FixedDecimal::from_str_rounded(s)
                    .ok()
                    .is_some_and(|q| q.is_positive())
        });
    let filled_qty = order_cum_qty
        .or_else(|| {
            data.get("qty")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("0")
        .to_string();
    let filled_avg_price = order
        .get("filled_avg_price")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| data.get("price").and_then(Value::as_str))
        .unwrap_or("0")
        .trim()
        .to_string();
    let order_status = order
        .get("status")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if event_kind == "fill" {
                "filled".to_string()
            } else {
                "partially_filled".to_string()
            }
        });
    let order_class = order
        .get("order_class")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "simple".to_string());
    let has_active_child_legs = order
        .get("legs")
        .and_then(Value::as_array)
        .is_some_and(|legs| {
            legs.iter().any(|leg| {
                let st = leg
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                !OrderStatus::from_broker_str(st).is_terminal()
            })
        });

    Some(OrderFillCallbackEvent {
        fill_id,
        order_id,
        client_order_id,
        parent_order_id,
        plugin_id: plugin_id.to_string(),
        symbol,
        asset_type,
        side,
        filled_qty,
        filled_avg_price,
        order_status,
        order_class,
        has_active_child_legs,
        armed_exit_order_ids: Vec::new(),
        occurred_at_utc,
    })
}

/// Poll one broker plugin once, priming historical fills on first observation and returning any
/// newly observed [`OrderFillCallbackEvent`]s (marked seen in `SeenFillStore` only after all
/// registered callback URLs succeed or bounded delivery rounds are exhausted).
pub async fn poll_plugin_once(
    state: &Arc<GatewayState>,
    plugin: &Arc<dyn BrokerPlugin>,
) -> Vec<OrderFillCallbackEvent> {
    let plugin_id = plugin.metadata().id;
    let fills = match plugin
        .list_fills(&FillFilter {
            symbol: None,
            limit: Some(100),
        })
        .await
    {
        Ok(f) => f,
        Err(e) => {
            debug!(plugin_id = %plugin_id, error = %e, "fill watcher list_fills skipped");
            return Vec::new();
        }
    };

    let all_orders = match plugin
        .list_orders(&OrderFilter {
            status: Some("all".to_string()),
            limit: Some(200),
            symbols: Vec::new(),
        })
        .await
    {
        Ok(o) => o,
        Err(e) => {
            debug!(plugin_id = %plugin_id, error = %e, "deferring fills until order history recovers");
            // Freeze the startup boundary once. Later fills must stay unseen for retry.
            let mut guard = state.seen_fills.lock().await;
            if !guard.is_plugin_primed(&plugin_id) {
                guard.prime_plugin(&plugin_id, &[], &fills);
            }
            drop(guard);
            reconcile_exit_plans_for_plugin(state, plugin).await;
            return Vec::new();
        }
    };

    let needs_prime = {
        let guard = state.seen_fills.lock().await;
        !guard.is_plugin_primed(&plugin_id)
    };
    if needs_prime {
        let mut guard = state.seen_fills.lock().await;
        if !guard.is_plugin_primed(&plugin_id) {
            guard.prime_plugin(&plugin_id, &all_orders, &fills);
            debug!(
                plugin_id = %plugin_id,
                historical_fills = fills.len(),
                "fill watcher primed historical fills safely"
            );
            drop(guard);
            // Reconcile any write-ahead exit plans persisted before a container restart!
            reconcile_exit_plans_for_plugin(state, plugin).await;
            return Vec::new();
        }
    }

    let mut events = Vec::new();
    // Iterate oldest-to-newest so callbacks fire in chronological fill order.
    for fill in fills.iter().rev() {
        let mut event = build_callback_event_from_fill(&plugin_id, fill, &all_orders);
        let first_attempt = {
            let mut guard = state.seen_fills.lock().await;
            guard.begin_event(&event.order_id, &event.fill_id, &event.filled_qty)
        };
        let Some(first_attempt) = first_attempt else {
            continue;
        };
        // Primary gateway-owned exit arming runs BEFORE callback dispatch so exits arm with zero
        // hop latency even if quant-agent is offline or restarting.
        arm_exit_on_fill_event(state, plugin, &mut event).await;
        if first_attempt {
            emit_order_filled_alert(state, &event);
        }
        let delivered_ok = dispatch_fill_callbacks_only(state, &event).await;
        {
            let mut guard = state.seen_fills.lock().await;
            guard.finish_event(
                &event.order_id,
                &event.fill_id,
                &event.filled_qty,
                delivered_ok,
            );
        }
        events.push(event);
    }

    // Drive retry-pending plans, partial-fill reconciliation, software stops, and next-open
    // multi-day option DAY exit re-arming.
    reconcile_exit_plans_for_plugin(state, plugin).await;
    events
}

fn emit_order_filled_alert(state: &GatewayState, event: &OrderFillCallbackEvent) {
    let notional = FixedDecimal::from_str_rounded(&event.filled_qty)
        .ok()
        .zip(FixedDecimal::from_str_rounded(&event.filled_avg_price).ok())
        .and_then(|(q, p)| q.checked_mul(p).ok());
    let detail = format!(
        "{} {} {} @ ${} (fill_id={})",
        event.side.to_ascii_uppercase(),
        event.filled_qty,
        event.symbol,
        event.filled_avg_price,
        event.fill_id
    );
    state.emit_alert(
        TradeAlertKind::OrderFilled,
        &event.plugin_id,
        Some(event.symbol.clone()),
        (!event.client_order_id.is_empty()).then_some(event.client_order_id.clone()),
        Some(event.order_id.clone()),
        notional,
        detail,
    );
}

/// Dispatch a signed [`OrderFillCallbackEvent`] to all registered callback URLs.
/// Returns `true` iff there are no registered URLs or every URL accepted the event (`2xx`).
pub async fn dispatch_fill_callbacks_only(
    state: &GatewayState,
    event: &OrderFillCallbackEvent,
) -> bool {
    let urls = state.fill_callbacks.urls();
    if urls.is_empty() {
        return true;
    }
    let Some(secret) = state
        .config
        .auth_token
        .as_ref()
        .map(|s| s.expose_secret().trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        warn!(
            fill_id = %event.fill_id,
            "fill callback URL(s) configured but TRADE_GATEWAY_AUTH_TOKEN is missing; refusing unsigned dispatch"
        );
        state.fill_callbacks.record_failed();
        return false;
    };

    let mut all_ok = true;
    for url in urls {
        match dispatch_signed_callback_to_url(
            &state.callback_http,
            &url,
            &secret,
            event,
            state.config.callback_retry_attempts,
            state.config.callback_retry_base_delay,
        )
        .await
        {
            Ok(()) => {
                state.fill_callbacks.record_ok();
                info!(
                    plugin_id = %event.plugin_id,
                    symbol = %event.symbol,
                    fill_id = %event.fill_id,
                    order_id = %event.order_id,
                    has_active_child_legs = event.has_active_child_legs,
                    "dispatched signed fill callback"
                );
            }
            Err(err) => {
                all_ok = false;
                state.fill_callbacks.record_failed();
                warn!(
                    plugin_id = %event.plugin_id,
                    symbol = %event.symbol,
                    fill_id = %event.fill_id,
                    order_id = %event.order_id,
                    error = %state.scrub_error_text(&err),
                    "fill callback delivery failed after retries"
                );
            }
        }
    }
    all_ok
}

/// Emit `OrderFilled` alert and dispatch a deduplicated [`OrderFillCallbackEvent`] to all
/// registered callback endpoints. Returns `true` iff every registered URL accepted the event.
pub async fn emit_fill_alert_and_dispatch(
    state: &GatewayState,
    event: &OrderFillCallbackEvent,
) -> bool {
    emit_order_filled_alert(state, event);
    dispatch_fill_callbacks_only(state, event).await
}

/// Emit the `OrderFilled` alert (once per fill) and dispatch instant-fill HTTP callbacks on a
/// bounded spawned task so HTTP order submission returns immediately after releasing
/// `order_gate_lock` without risk of distributed deadlock.
pub async fn dispatch_deduplicated_fill_event_async(
    state: &Arc<GatewayState>,
    event: OrderFillCallbackEvent,
) {
    let first_attempt = {
        let mut guard = state.seen_fills.lock().await;
        guard.begin_event(&event.order_id, &event.fill_id, &event.filled_qty)
    };
    let Some(first_attempt) = first_attempt else {
        return;
    };
    if first_attempt {
        emit_order_filled_alert(state, &event);
    }
    if !state.fill_callbacks.has_callbacks() {
        let mut guard = state.seen_fills.lock().await;
        guard.finish_event(&event.order_id, &event.fill_id, &event.filled_qty, true);
        return;
    }
    match Arc::clone(&state.callback_dispatch_semaphore).try_acquire_owned() {
        Ok(permit) => {
            let st = Arc::clone(state);
            tokio::spawn(async move {
                let _permit = permit;
                let delivered_ok = dispatch_fill_callbacks_only(&st, &event).await;
                let mut guard = st.seen_fills.lock().await;
                guard.finish_event(
                    &event.order_id,
                    &event.fill_id,
                    &event.filled_qty,
                    delivered_ok,
                );
            });
        }
        Err(_) => {
            warn!(
                fill_id = %event.fill_id,
                order_id = %event.order_id,
                "instant-fill callback concurrency cap reached; leaving fill unseen for poller retry"
            );
            state
                .seen_fills
                .lock()
                .await
                .cancel_in_flight_event(&event.fill_id);
        }
    }
}

/// Process a single fill event pushed by a real-time broker WebSocket stream.
pub async fn handle_realtime_fill_event(
    state: &Arc<GatewayState>,
    mut event: OrderFillCallbackEvent,
) -> bool {
    let first_attempt = {
        let mut guard = state.seen_fills.lock().await;
        guard.begin_event(&event.order_id, &event.fill_id, &event.filled_qty)
    };
    let Some(first_attempt) = first_attempt else {
        return false;
    };

    // If the WS payload did not report active child legs directly on `order.legs`, do a quick
    // open-order correlation check for bracket orders strictly matching `parent_order_id`.
    if !event.has_active_child_legs && event.order_class == "bracket" {
        if let Ok(plugin) = state.registry.resolve(Some(&event.plugin_id)) {
            if let Ok(open_orders) = plugin
                .list_orders(&OrderFilter {
                    status: Some("open".to_string()),
                    limit: Some(100),
                    symbols: vec![event.symbol.clone()],
                })
                .await
            {
                let side_opt = match event.side.trim().to_ascii_lowercase().as_str() {
                    "buy" => Some(OrderSide::Buy),
                    "sell" | "sell_short" | "sell_short_exempt" => Some(OrderSide::Sell),
                    _ => None,
                };
                if let Some(side) = side_opt {
                    let clean_order_id = event.order_id.trim();
                    if detect_active_child_legs(
                        None,
                        clean_order_id,
                        &event.symbol,
                        side,
                        &open_orders,
                    ) || open_orders.iter().any(|o| {
                        !o.status.is_terminal()
                            && o.parent_order_id.as_deref() == Some(clean_order_id)
                            && canonical_symbol_eq(&o.symbol, &event.symbol)
                            && o.side != side
                            && matches!(o.order_class, OrderClass::Bracket | OrderClass::Oco)
                    }) {
                        event.has_active_child_legs = true;
                    }
                }
            }
        }
    }

    // Primary gateway-owned exit arming runs immediately upon real-time fill!
    if let Ok(plugin) = state.registry.resolve(Some(&event.plugin_id)) {
        arm_exit_on_fill_event(state, &plugin, &mut event).await;
    }

    if first_attempt {
        emit_order_filled_alert(state, &event);
    }
    let delivered_ok = dispatch_fill_callbacks_only(state, &event).await;
    {
        let mut guard = state.seen_fills.lock().await;
        guard.finish_event(
            &event.order_id,
            &event.fill_id,
            &event.filled_qty,
            delivered_ok,
        );
    }
    true
}

fn is_alpaca_ws_auth_rejected(raw_json: &str) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
        return false;
    };
    val.get("stream").and_then(Value::as_str) == Some("authorization")
        && val
            .get("data")
            .and_then(|d| d.get("status"))
            .and_then(Value::as_str)
            .is_some_and(|st| st.eq_ignore_ascii_case("unauthorized"))
}

fn spawn_realtime_fill_handler(
    state: &Arc<GatewayState>,
    plugin_id: &str,
    ev: OrderFillCallbackEvent,
) {
    match Arc::clone(&state.callback_dispatch_semaphore).try_acquire_owned() {
        Ok(permit) => {
            let st = Arc::clone(state);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_realtime_fill_event(&st, ev).await;
            });
        }
        Err(_) => {
            warn!(
                plugin_id = %plugin_id,
                fill_id = %ev.fill_id,
                order_id = %ev.order_id,
                "WS fill dispatch concurrency cap reached; leaving fill unseen for poller fallback"
            );
        }
    }
}

/// Compute a non-reversible SHA-256 fingerprint for a stream specification (including endpoint and
/// credentials) so rotated credentials rotate the active WebSocket task without storing secrets.
pub fn trade_updates_stream_fingerprint(spec: &TradeUpdatesStreamSpec) -> String {
    let mut hasher = Sha256::new();
    match spec {
        TradeUpdatesStreamSpec::Alpaca {
            plugin_id,
            ws_url,
            api_key,
            api_secret,
        } => {
            hasher.update(b"alpaca\0");
            hasher.update(plugin_id.as_bytes());
            hasher.update(b"\0");
            hasher.update(ws_url.as_bytes());
            hasher.update(b"\0");
            hasher.update(api_key.expose_secret().as_bytes());
            hasher.update(b"\0");
            hasher.update(api_secret.expose_secret().as_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

const WS_PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PROXY_CONNECT_HEADER_BYTES: usize = 16 * 1024;

fn format_authority_host_port(host: &str, port: u16) -> String {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

fn ip_matches_cidr(ip: IpAddr, cidr_str: &str) -> bool {
    let Some((net_raw, prefix_raw)) = cidr_str.split_once('/') else {
        return false;
    };
    let Ok(prefix_len) = prefix_raw.trim().parse::<u32>() else {
        return false;
    };
    let Ok(net_ip) = net_raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    else {
        return false;
    };
    match (ip, net_ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix_len <= 32 => {
            let mask = if prefix_len == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix_len)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix_len <= 128 => {
            let mask = if prefix_len == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix_len)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn split_no_proxy_host_port(raw_entry: &str) -> (&str, Option<u16>) {
    let entry = raw_entry.trim();
    if let Some(rest) = entry.strip_prefix('[') {
        if let Some((h, after)) = rest.split_once(']') {
            let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (h, port);
        }
    }
    if entry.contains('/') {
        return (entry, None);
    }
    if let Some((h, p)) = entry.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (h, Some(port));
            }
        }
    }
    (entry, None)
}

fn host_matches_no_proxy(host: &str, port: u16, no_proxy_csv: &str) -> bool {
    let target_host = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if target_host.is_empty() {
        return false;
    }
    let target_ip = target_host.parse::<IpAddr>().ok();

    for raw in no_proxy_csv.split(',') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "*" {
            return true;
        }
        let (pat_raw, pat_port) = split_no_proxy_host_port(trimmed);
        if let Some(pp) = pat_port {
            if pp != port {
                continue;
            }
        }
        if let Some(ip) = target_ip {
            if pat_raw.contains('/') && ip_matches_cidr(ip, pat_raw) {
                return true;
            }
        }
        let pat = pat_raw
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        let pat_no_dot = pat
            .strip_prefix("*.")
            .unwrap_or(&pat)
            .trim_start_matches('.');
        if pat_no_dot.is_empty() {
            continue;
        }
        if target_host == pat_no_dot || target_host.ends_with(&format!(".{pat_no_dot}")) {
            return true;
        }
    }
    false
}

fn resolve_ws_proxy_url_with_env<F>(ws_url: &Url, get_env: F) -> Result<Option<Url>, String>
where
    F: Fn(&str) -> Option<String>,
{
    let host = ws_url
        .host_str()
        .ok_or_else(|| "WebSocket URL is missing host".to_string())?;
    let port = ws_url
        .port_or_known_default()
        .ok_or_else(|| "WebSocket URL is missing port".to_string())?;

    let no_proxy = get_env("NO_PROXY")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| get_env("no_proxy").filter(|s| !s.trim().is_empty()));
    if let Some(np) = no_proxy {
        if host_matches_no_proxy(host, port, &np) {
            return Ok(None);
        }
    }

    let scheme = ws_url.scheme().to_ascii_lowercase();
    let proxy_keys: &[&str] = match scheme.as_str() {
        "wss" | "https" => &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"],
        _ => &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"],
    };
    let Some(raw_proxy) = proxy_keys
        .iter()
        .find_map(|k| get_env(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty()))
    else {
        return Ok(None);
    };

    let candidate = if raw_proxy.contains("://") {
        raw_proxy
    } else {
        format!("http://{raw_proxy}")
    };
    let parsed = Url::parse(&candidate)
        .map_err(|e| format!("invalid proxy URL in environment: {e}"))?;
    let proxy_scheme = parsed.scheme().to_ascii_lowercase();
    if proxy_scheme != "http" {
        return Err(format!(
            "unsupported WebSocket proxy scheme {proxy_scheme:?} (expected http:// HTTP CONNECT proxy)"
        ));
    }
    if parsed.host_str().is_none() {
        return Err("WebSocket proxy URL is missing host".to_string());
    }
    Ok(Some(parsed))
}

async fn establish_http_connect_tunnel(
    proxy_url: &Url,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, String> {
    let proxy_host = proxy_url
        .host_str()
        .ok_or_else(|| "proxy URL missing host".to_string())?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let proxy_port = proxy_url.port_or_known_default().unwrap_or(8080);

    let mut stream = tokio::time::timeout(
        WS_PROXY_CONNECT_TIMEOUT,
        TcpStream::connect((proxy_host, proxy_port)),
    )
    .await
    .map_err(|_| format!("timed out connecting to HTTP proxy {proxy_host}:{proxy_port}"))?
    .map_err(|e| format!("failed connecting to HTTP proxy {proxy_host}:{proxy_port}: {e}"))?;
    let _ = stream.set_nodelay(true);

    let authority = format_authority_host_port(target_host, target_port);
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if !proxy_url.username().is_empty() || proxy_url.password().is_some() {
        let user = percent_encoding::percent_decode_str(proxy_url.username()).decode_utf8_lossy();
        let pass = percent_encoding::percent_decode_str(proxy_url.password().unwrap_or(""))
            .decode_utf8_lossy();
        let creds = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {creds}\r\n"));
    }
    req.push_str("\r\n");

    tokio::time::timeout(WS_PROXY_CONNECT_TIMEOUT, async {
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("HTTP proxy CONNECT write failed: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("HTTP proxy CONNECT flush failed: {e}"))?;

        // Read response headers byte-by-byte until `\r\n\r\n` so zero post-CONNECT TLS/WS
        // bytes are buffered away before handing `stream` to `tokio_tungstenite`.
        let mut buf = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        loop {
            let n = stream
                .read(&mut byte)
                .await
                .map_err(|e| format!("HTTP proxy CONNECT read failed: {e}"))?;
            if n == 0 {
                return Err("HTTP proxy closed connection during CONNECT handshake".to_string());
            }
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n\r\n") {
                break;
            }
            if buf.len() >= MAX_PROXY_CONNECT_HEADER_BYTES {
                return Err("HTTP proxy CONNECT response headers exceeded 16 KiB limit".to_string());
            }
        }

        let header_text = String::from_utf8_lossy(&buf);
        let status_line = header_text.lines().next().unwrap_or("").trim();
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok());
        if !status_code.is_some_and(|c| (200..=299).contains(&c)) {
            return Err(format!(
                "HTTP proxy CONNECT to {authority} rejected: {status_line}"
            ));
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| format!("HTTP proxy CONNECT handshake timed out via {proxy_host}:{proxy_port}"))??;

    Ok(stream)
}

async fn connect_ws_via_optional_proxy(
    ws_url: &str,
    proxy_url: Option<&Url>,
) -> Result<(WebSocketStream<MaybeTlsStream<TcpStream>>, Option<String>), String> {
    if let Some(proxy) = proxy_url {
        let parsed_ws = Url::parse(ws_url).map_err(|e| format!("invalid WebSocket URL: {e}"))?;
        let target_host = parsed_ws
            .host_str()
            .ok_or_else(|| "WebSocket URL missing host".to_string())?;
        let target_port = parsed_ws
            .port_or_known_default()
            .ok_or_else(|| "WebSocket URL missing port".to_string())?;
        let proxy_label = format!(
            "{}:{}",
            proxy.host_str().unwrap_or("proxy"),
            proxy.port_or_known_default().unwrap_or(8080)
        );
        let tunnel = establish_http_connect_tunnel(proxy, target_host, target_port).await?;
        let (ws, _) = tokio::time::timeout(
            WS_PROXY_CONNECT_TIMEOUT,
            tokio_tungstenite::client_async_tls(ws_url, tunnel),
        )
        .await
        .map_err(|_| format!("WebSocket TLS/upgrade handshake timed out via proxy {proxy_label}"))?
        .map_err(|e| format!("WebSocket handshake via proxy {proxy_label} failed: {e}"))?;
        Ok((ws, Some(proxy_label)))
    } else {
        let (ws, _) = tokio::time::timeout(
            WS_PROXY_CONNECT_TIMEOUT,
            tokio_tungstenite::connect_async(ws_url),
        )
        .await
        .map_err(|_| "direct WebSocket connect timed out".to_string())?
        .map_err(|e| e.to_string())?;
        Ok((ws, None))
    }
}

async fn connect_ws_with_env_proxy(
    ws_url: &str,
) -> Result<(WebSocketStream<MaybeTlsStream<TcpStream>>, Option<String>), String> {
    let parsed_ws = Url::parse(ws_url).map_err(|e| format!("invalid WebSocket URL: {e}"))?;
    let proxy = resolve_ws_proxy_url_with_env(&parsed_ws, |k| std::env::var(k).ok())?;
    connect_ws_via_optional_proxy(ws_url, proxy.as_ref()).await
}

async fn run_alpaca_ws_loop(state: Arc<GatewayState>, spec: TradeUpdatesStreamSpec) {
    let TradeUpdatesStreamSpec::Alpaca {
        plugin_id,
        ws_url,
        api_key,
        api_secret,
    } = spec;
    let mut reconnect_delay = Duration::from_secs(1);
    let mut consecutive_connect_failures: u64 = 0;

    loop {
        match connect_ws_with_env_proxy(&ws_url).await {
            Ok((mut ws, proxy_via)) => {
                consecutive_connect_failures = 0;
                if let Some(ref proxy_label) = proxy_via {
                    info!(
                        plugin_id = %plugin_id,
                        proxy = %proxy_label,
                        "connected to Alpaca trade_updates WebSocket stream via HTTP proxy"
                    );
                } else {
                    info!(plugin_id = %plugin_id, "connected to Alpaca trade_updates WebSocket stream");
                }
                reconnect_delay = Duration::from_secs(1);

                let auth_msg = serde_json::json!({
                    "action": "auth",
                    "key": api_key.expose_secret(),
                    "secret": api_secret.expose_secret(),
                })
                .to_string();
                if let Err(e) = ws.send(Message::Text(auth_msg.into())).await {
                    warn!(plugin_id = %plugin_id, error = %e, "Alpaca WS auth send failed");
                    tokio::time::sleep(reconnect_delay).await;
                    reconnect_delay = (reconnect_delay * 2).min(Duration::from_secs(60));
                    continue;
                }

                let listen_msg = serde_json::json!({
                    "action": "listen",
                    "data": { "streams": ["trade_updates"] }
                })
                .to_string();
                if let Err(e) = ws.send(Message::Text(listen_msg.into())).await {
                    warn!(plugin_id = %plugin_id, error = %e, "Alpaca WS listen send failed");
                    tokio::time::sleep(reconnect_delay).await;
                    reconnect_delay = (reconnect_delay * 2).min(Duration::from_secs(60));
                    continue;
                }

                let ws_idle_timeout = Duration::from_secs(45);
                let mut awaiting_pong = false;

                loop {
                    let next_frame = match tokio::time::timeout(ws_idle_timeout, ws.next()).await {
                        Ok(Some(frame)) => {
                            awaiting_pong = false;
                            frame
                        }
                        Ok(None) => {
                            info!(plugin_id = %plugin_id, "Alpaca trade_updates WebSocket ended; reconnecting");
                            break;
                        }
                        Err(_) => {
                            if awaiting_pong {
                                warn!(plugin_id = %plugin_id, "Alpaca trade_updates WebSocket keepalive pong timed out; reconnecting");
                                break;
                            }
                            awaiting_pong = true;
                            if let Err(e) = ws.send(Message::Ping(Vec::new().into())).await {
                                warn!(plugin_id = %plugin_id, error = %e, "Alpaca WS keepalive ping failed; reconnecting");
                                break;
                            }
                            continue;
                        }
                    };
                    match next_frame {
                        Ok(Message::Text(txt)) => {
                            if is_alpaca_ws_auth_rejected(txt.as_str()) {
                                warn!(plugin_id = %plugin_id, "Alpaca trade_updates WebSocket authorization rejected; reconnecting with backoff");
                                break;
                            }
                            if let Some(ev) = parse_alpaca_trade_update_event(&plugin_id, txt.as_str()) {
                                spawn_realtime_fill_handler(&state, &plugin_id, ev);
                            }
                        }
                        Ok(Message::Binary(bin)) => {
                            if let Ok(txt) = std::str::from_utf8(&bin) {
                                if is_alpaca_ws_auth_rejected(txt) {
                                    warn!(plugin_id = %plugin_id, "Alpaca trade_updates WebSocket authorization rejected (binary frame); reconnecting with backoff");
                                    break;
                                }
                                if let Some(ev) = parse_alpaca_trade_update_event(&plugin_id, txt) {
                                    spawn_realtime_fill_handler(&state, &plugin_id, ev);
                                }
                            }
                        }
                        Ok(Message::Ping(payload)) => {
                            let _ = ws.send(Message::Pong(payload)).await;
                        }
                        Ok(Message::Pong(_)) => {
                            awaiting_pong = false;
                        }
                        Ok(Message::Close(_)) => {
                            info!(plugin_id = %plugin_id, "Alpaca trade_updates WebSocket closed; reconnecting");
                            break;
                        }
                        Ok(_) => {}
                        Err(e) => {
                            warn!(plugin_id = %plugin_id, error = %e, "Alpaca trade_updates WebSocket read error; reconnecting");
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                consecutive_connect_failures = consecutive_connect_failures.saturating_add(1);
                let scrubbed = state.scrub_error_text(&e);
                if consecutive_connect_failures == 1
                    || consecutive_connect_failures.is_multiple_of(10)
                {
                    warn!(
                        plugin_id = %plugin_id,
                        consecutive_failures = consecutive_connect_failures,
                        error = %scrubbed,
                        "Alpaca trade_updates WebSocket connect error; backing off (polling fallback active)"
                    );
                } else {
                    debug!(
                        plugin_id = %plugin_id,
                        consecutive_failures = consecutive_connect_failures,
                        error = %scrubbed,
                        "Alpaca trade_updates WebSocket connect error; backing off (polling fallback active)"
                    );
                }
            }
        }
        tokio::time::sleep(reconnect_delay).await;
        reconnect_delay = (reconnect_delay * 2).min(Duration::from_secs(60));
    }
}

/// Spawn the background fill watcher (Alpaca WS stream + bounded polling across all plugins).
///
/// Safe to call once on server startup (or in integration tests). Returns the main poller
/// [`tokio::task::JoinHandle`] so tests can cleanly abort it when done.
pub fn spawn_fill_watcher(state: Arc<GatewayState>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut active_ws_keys: HashMap<String, (String, tokio::task::JoinHandle<()>)> =
            HashMap::new();

        // Initial prime pass across all currently registered plugins before starting streams.
        for plugin in state.registry.list_plugins() {
            let _ = poll_plugin_once(&state, &plugin).await;
        }

        let poll_interval = state.config.fill_poll_interval.max(Duration::from_millis(25));
        let mut ticker = tokio::time::interval(poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            // Ensure every plugin exposing a trade_updates WebSocket stream has a live watcher task,
            // rotating (abort + respawn) whenever the URL or credential fingerprint changes.
            let mut seen_slots: HashSet<String> = HashSet::new();
            for plugin in state.registry.list_plugins() {
                if let Some(spec) = plugin.trade_updates_stream() {
                    let slot = match &spec {
                        TradeUpdatesStreamSpec::Alpaca { plugin_id, .. } => {
                            format!("alpaca:{plugin_id}")
                        }
                    };
                    let fingerprint = trade_updates_stream_fingerprint(&spec);
                    seen_slots.insert(slot.clone());
                    let needs_spawn = match active_ws_keys.get(&slot) {
                        Some((existing_fp, handle)) => {
                            existing_fp != &fingerprint || handle.is_finished()
                        }
                        None => true,
                    };
                    if needs_spawn {
                        if let Some((_, old_handle)) = active_ws_keys.remove(&slot) {
                            old_handle.abort();
                        }
                        let st = Arc::clone(&state);
                        let handle = tokio::spawn(async move {
                            run_alpaca_ws_loop(st, spec).await;
                        });
                        active_ws_keys.insert(slot, (fingerprint, handle));
                    }
                }
            }
            active_ws_keys.retain(|slot, (_, handle)| {
                if seen_slots.contains(slot) {
                    true
                } else {
                    handle.abort();
                    false
                }
            });

            ticker.tick().await;

            for plugin in state.registry.list_plugins() {
                let _ = poll_plugin_once(&state, &plugin).await;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_url_validation_allows_safe_targets_and_blocks_ssrf_imds() {
        let extra = vec!["trader.internal.example".to_string()];

        // Allowed targets
        assert!(validate_fill_callback_url("http://127.0.0.1:8787/v1/callbacks/order-filled", &[]).is_ok());
        assert!(validate_fill_callback_url("http://localhost:8787/v1/callbacks/order-filled", &[]).is_ok());
        assert!(validate_fill_callback_url("http://[::1]:8787/v1/callbacks/order-filled", &[]).is_ok());
        assert!(validate_fill_callback_url("http://quant-agent:8787/v1/callbacks/order-filled", &[]).is_ok());
        assert!(validate_fill_callback_url("http://live-trader-ui:8787/v1/callbacks/order-filled", &[]).is_ok());
        assert!(validate_fill_callback_url("https://agent.example.com/v1/callbacks/order-filled", &[]).is_ok());
        assert!(validate_fill_callback_url("http://trader.internal.example:8787/cb", &extra).is_ok());

        // Rejected SSRF / IMDS / unsafe targets
        for bad in [
            "",
            "ftp://127.0.0.1:8787/cb",
            "http://user:pass@127.0.0.1:8787/cb",
            "http://127.0.0.1:8787/cb#frag",
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "http://[fd00:c1::a9fe:a9fe]/opc/v2/instance/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[fe80::1]/cb",
            "http://0.0.0.0:8787/cb",
            "http://[::]:8787/cb",
            "http://metadata.internal/cb",
            "https://metadata.internal/cb",
            "http://192.168.1.50:8787/cb",
            "http://example.com/v1/callbacks/order-filled",
        ] {
            assert!(
                validate_fill_callback_url(bad, &[]).is_err(),
                "expected callback URL {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn hmac_signature_roundtrip_and_tamper_rejection() {
        let secret = "super-secret-gateway-token-0123456789";
        let body = br#"{"fill_id":"f-1","symbol":"AAPL"}"#;
        let ts = 1_765_000_000;
        let sig = sign_fill_callback_payload(secret, ts, body);
        assert!(sig.starts_with("sha256="));
        assert!(verify_fill_callback_signature(secret, ts, body, &sig));
        assert!(!verify_fill_callback_signature(secret, ts + 1, body, &sig));
        assert!(!verify_fill_callback_signature("wrong-secret-0123456789", ts, body, &sig));
        assert!(!verify_fill_callback_signature(secret, ts, b"{}", &sig));
    }

    #[test]
    fn parse_alpaca_ws_trade_update_fill_and_active_child_legs() {
        let raw = r#"{
            "stream": "trade_updates",
            "data": {
                "event": "fill",
                "execution_id": "exec-998877",
                "qty": "5",
                "price": "198.50",
                "timestamp": "2026-12-08T15:00:01Z",
                "order": {
                    "id": "ord-parent-1",
                    "client_order_id": "qv-entry-1",
                    "symbol": "BRK.B",
                    "asset_class": "us_equity",
                    "side": "buy",
                    "order_class": "bracket",
                    "status": "filled",
                    "filled_qty": "5",
                    "filled_avg_price": "198.50",
                    "legs": [
                        {"id": "leg-tp", "status": "new"},
                        {"id": "leg-sl", "status": "held"}
                    ]
                }
            }
        }"#;
        let ev = parse_alpaca_trade_update_event("alpaca", raw).unwrap();
        assert_eq!(ev.fill_id, "exec-998877");
        assert_eq!(ev.order_id, "ord-parent-1");
        assert_eq!(ev.client_order_id, "qv-entry-1");
        assert_eq!(ev.symbol, "BRK-B");
        assert_eq!(ev.asset_type, "equity");
        assert_eq!(ev.side, "buy");
        assert_eq!(ev.filled_qty, "5");
        assert_eq!(ev.filled_avg_price, "198.50");
        assert_eq!(ev.order_status, "filled");
        assert_eq!(ev.order_class, "bracket");
        assert!(ev.has_active_child_legs);
    }

    #[test]
    fn ws_proxy_env_resolution_honors_https_http_and_no_proxy_rules() {
        let wss = Url::parse("wss://paper-api.alpaca.markets/stream").unwrap();
        let ws_local = Url::parse("ws://10.42.2.10:8788/stream").unwrap();
        let ws_svc = Url::parse("ws://quantvibe-trader-cb.svc.cluster.local:8789/stream").unwrap();

        let env_map = |pairs: &[(&str, &str)]| {
            let map: BTreeMap<String, String> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            move |k: &str| map.get(k).cloned()
        };

        // 1. HTTPS_PROXY used for wss:// when not matched by NO_PROXY
        let get = env_map(&[
            ("HTTPS_PROXY", "http://vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888"),
            ("NO_PROXY", "127.0.0.1,localhost,.svc,.cluster.local,10.42.0.0/16,10.43.0.0/16"),
        ]);
        let resolved = resolve_ws_proxy_url_with_env(&wss, &get).unwrap().unwrap();
        assert_eq!(
            resolved.as_str(),
            "http://vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888/"
        );

        // 2. NO_PROXY CIDR and suffix bypass proxy
        assert!(resolve_ws_proxy_url_with_env(&ws_local, &get).unwrap().is_none());
        assert!(resolve_ws_proxy_url_with_env(&ws_svc, &get).unwrap().is_none());

        // 3. NO_PROXY wildcard bypasses all
        let get_star = env_map(&[
            ("HTTPS_PROXY", "http://proxy.internal:8888"),
            ("NO_PROXY", "*"),
        ]);
        assert!(resolve_ws_proxy_url_with_env(&wss, &get_star).unwrap().is_none());

        // 4. Bare host:port proxy normalized to http://
        let get_bare = env_map(&[("https_proxy", "127.0.0.1:8888")]);
        let bare_url = resolve_ws_proxy_url_with_env(&wss, &get_bare).unwrap().unwrap();
        assert_eq!(bare_url.host_str(), Some("127.0.0.1"));
        assert_eq!(bare_url.port(), Some(8888));

        // 5. Unsupported proxy scheme fails cleanly
        let get_socks = env_map(&[("HTTPS_PROXY", "socks5://127.0.0.1:1080")]);
        assert!(resolve_ws_proxy_url_with_env(&wss, &get_socks).is_err());

        // 6. No proxy env vars -> direct connection
        let get_empty = env_map(&[]);
        assert!(resolve_ws_proxy_url_with_env(&wss, &get_empty).unwrap().is_none());
    }

    #[tokio::test]
    async fn ws_connects_and_streams_frames_through_http_connect_proxy() {
        use tokio::net::TcpListener;

        // 1. Start a local loopback WebSocket server
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let ws_server = tokio::spawn(async move {
            let (stream, _) = ws_listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let first = ws.next().await.unwrap().unwrap();
            assert!(matches!(first, Message::Text(ref t) if t.contains("hello-via-proxy")));
            ws.send(Message::Text(r#"{"stream":"trade_updates","ok":true}"#.into()))
                .await
                .unwrap();
            let _ = ws.close(None).await;
        });

        // 2. Start a local HTTP CONNECT proxy validating target authority and Basic auth
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let expected_auth = format!(
            "Proxy-Authorization: Basic {}",
            base64::engine::general_purpose::STANDARD.encode("alice:s3cr3t")
        );
        let proxy_server = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut b = [0u8; 1];
            while !req_buf.ends_with(b"\r\n\r\n") {
                let n = client.read(&mut b).await.unwrap();
                assert!(n > 0);
                req_buf.push(b[0]);
            }
            let req_text = String::from_utf8(req_buf).unwrap();
            let first_line = req_text.lines().next().unwrap();
            let mut parts = first_line.split_whitespace();
            assert_eq!(parts.next(), Some("CONNECT"));
            let authority = parts.next().unwrap().to_string();
            assert!(
                req_text.contains(&expected_auth),
                "proxy missing expected Proxy-Authorization header: {req_text}"
            );

            let mut upstream = TcpStream::connect(&authority).await.unwrap();
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        let ws_url = format!("ws://{ws_addr}/stream");
        let proxy_url = Url::parse(&format!("http://alice:s3cr3t@{proxy_addr}")).unwrap();
        let (mut ws, proxy_label) = connect_ws_via_optional_proxy(&ws_url, Some(&proxy_url))
            .await
            .expect("WS connect via HTTP CONNECT proxy must succeed");
        assert_eq!(proxy_label.as_deref(), Some(proxy_addr.to_string().as_str()));

        ws.send(Message::Text("hello-via-proxy".into()))
            .await
            .unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        assert!(matches!(reply, Message::Text(ref t) if t.contains("trade_updates")));
        let _ = ws.close(None).await;
        drop(ws);

        ws_server.await.unwrap();
        proxy_server.await.unwrap();
    }

    #[tokio::test]
    async fn ws_http_connect_proxy_non_200_returns_clear_error() {
        use tokio::net::TcpListener;

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_server = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut b = [0u8; 1];
            while !req_buf.ends_with(b"\r\n\r\n") {
                if client.read(&mut b).await.unwrap() == 0 {
                    break;
                }
                req_buf.push(b[0]);
            }
            let _ = client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await;
        });

        let proxy_url = Url::parse(&format!("http://{proxy_addr}")).unwrap();
        let err = connect_ws_via_optional_proxy("wss://paper-api.alpaca.markets/stream", Some(&proxy_url))
            .await
            .unwrap_err();
        assert!(err.contains("403 Forbidden"), "unexpected error: {err}");
        proxy_server.await.unwrap();
    }

    #[tokio::test]
    async fn ws_wss_initiates_tls_client_hello_with_sni_over_http_connect_proxy() {
        use tokio::net::TcpListener;

        // Also verify wildcard `*.` NO_PROXY matching.
        assert!(host_matches_no_proxy(
            "api.svc.cluster.local",
            443,
            "*.svc.cluster.local"
        ));
        assert!(!host_matches_no_proxy(
            "paper-api.alpaca.markets",
            443,
            "*.svc.cluster.local"
        ));

        // Capture the raw bytes sent through the CONNECT tunnel to prove `client_async_tls`
        // actually performs a rustls TLS handshake with the target SNI (`paper-api.alpaca.markets`)
        // instead of failing/panicking on missing CryptoProvider or sending plaintext WS.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap();
            buf.truncate(n);
            buf
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut b = [0u8; 1];
            while !req_buf.ends_with(b"\r\n\r\n") {
                let n = client.read(&mut b).await.unwrap();
                assert!(n > 0);
                req_buf.push(b[0]);
            }
            let req_text = String::from_utf8(req_buf).unwrap();
            assert!(
                req_text.starts_with("CONNECT paper-api.alpaca.markets:443 HTTP/1.1\r\n"),
                "unexpected CONNECT request: {req_text}"
            );
            let mut upstream = TcpStream::connect(upstream_addr).await.unwrap();
            // Exercise RFC 9110 2xx CONNECT acceptance (200) and bidirectional forwarding.
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        let proxy_url = Url::parse(&format!("http://{proxy_addr}")).unwrap();
        let res = connect_ws_via_optional_proxy(
            "wss://paper-api.alpaca.markets/stream",
            Some(&proxy_url),
        )
        .await;
        // Upstream closes immediately after capturing ClientHello -> handshake returns Err, NOT panic.
        assert!(res.is_err(), "expected TLS handshake EOF from capture listener");

        let captured = upstream_task.await.unwrap();
        proxy_task.await.unwrap();
        assert!(
            captured.len() > 40,
            "expected TLS ClientHello bytes, got {} bytes",
            captured.len()
        );
        // TLS Handshake record (0x16), legacy version 0x03 0x01..=0x03, HandshakeType::ClientHello (0x01)
        assert_eq!(captured[0], 0x16, "first byte must be TLS Handshake record");
        assert_eq!(captured[1], 0x03, "second byte must be TLS major version 3");
        assert_eq!(captured[5], 0x01, "handshake message must be ClientHello");
        assert!(
            captured
                .windows(b"paper-api.alpaca.markets".len())
                .any(|w| w == b"paper-api.alpaca.markets"),
            "TLS ClientHello must carry SNI hostname paper-api.alpaca.markets"
        );
    }
}
