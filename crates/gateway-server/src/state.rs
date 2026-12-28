//! Shared runtime state, persistent User Trading Preferences, Stage B Pending Approval Queue,
//! Trade Alert ledger & write-only encrypted alert destination dispatcher, and vault-to-plugin activation.

use crate::exit_arming::{
    quarantine_corrupt_file, GatewayExitPlanStore, DEFAULT_EXIT_RETRY_BASE_MS,
};
use crate::fill_watcher::{
    FillCallbackRegistry, SeenFillStore, DEFAULT_CALLBACK_RETRY_ATTEMPTS,
    DEFAULT_CALLBACK_RETRY_BASE_MS, DEFAULT_FILL_POLL_INTERVAL_SECS,
};
use crate::notify_hub::{
    dispatch_bark_alert, dispatch_trade_alert, BarkConfig, NotifyHubConfig,
    NotifyHubDeliveryReceipt,
};
use chrono::{NaiveDate, Utc};
use chrono_tz::America::New_York;
use gateway_core::proto::{encode_proto, ProtoTradeAlert, CONTENT_TYPE_PROTOBUF};
use gateway_core::vault::{atomic_write_0600_file, read_non_symlink_file, validate_profile_id};
use gateway_core::{
    redact_secrets, validate_alert_destination_url, Account, AlertDestinationKind,
    AlertDestinationStatus, ApprovalStatus, CredentialStatus, ExecutionEnvironment, Fill,
    FixedDecimal, GatewayError, HealthStatus, IdempotencyLedger, KillSwitchState, LiveSafetyLocks,
    OrderRequest, PendingApprovalOrder, RiskPolicyConfig, SaveAlertDestinationRequest,
    SaveCredentialsRequest, SecretString, TradeAlert, TradeAlertKind, TradeAlertLedger,
    UserTradingPreferences, WashSaleCooldown, WashSaleLossEvent, WriteOnlyCredentialVault,
    extract_realized_loss_events_from_fills, reconstruct_wash_sale_cooldowns,
};
use gateway_plugin_sdk::{PluginManifest, PluginRegistry};
use plugin_alpaca::{AlpacaCredentials, AlpacaPlugin, AlpacaPluginConfig};
use plugin_robinhood::{RobinhoodAuth, RobinhoodPlugin, RobinhoodPluginConfig};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use uuid::Uuid;

const PREFERENCES_FILE_NAME: &str = "preferences.json";
const KILL_SWITCH_FILE_NAME: &str = "kill_switch.json";
const ORDER_COUNT_FILE: &str = "order_count.json";
const PENDING_APPROVALS_FILE_NAME: &str = "pending_approvals.json";
const ALERT_DESTINATIONS_FILE_NAME: &str = "alert_destinations.json";
const WASH_SALE_LOSSES_FILE_NAME: &str = "wash_sale_losses.json";
const MAX_PERSISTED_WASH_SALE_LOSSES: usize = 2_000;
const MAX_RESOLVED_PENDING_APPROVALS: usize = 500;
pub const MAX_CONCURRENT_ALERT_DISPATCHES: usize = 64;
pub const MAX_CONCURRENT_CALLBACK_DISPATCHES: usize = 64;
pub const DEFAULT_READYZ_PROBE_TIMEOUT_MS: u64 = 3_500;
const PLUGIN_HEALTH_CACHE_TTL: Duration = Duration::from_secs(120);
pub const ALERT_VAULT_PLUGIN_ID: &str = "alert_destination";

fn prune_resolved_approvals(map: &mut BTreeMap<String, PendingApprovalOrder>) {
    let mut resolved: Vec<(String, String)> = map
        .iter()
        .filter(|(_, item)| item.status != ApprovalStatus::Pending)
        .map(|(id, item)| {
            let ts = item
                .resolved_at_utc
                .as_deref()
                .unwrap_or(&item.created_at_utc)
                .to_string();
            (ts, id.clone())
        })
        .collect();
    if resolved.len() <= MAX_RESOLVED_PENDING_APPROVALS {
        return;
    }
    resolved.sort();
    let excess = resolved.len() - MAX_RESOLVED_PENDING_APPROVALS;
    for (_, id) in resolved.into_iter().take(excess) {
        map.remove(&id);
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedWashSaleLosses {
    losses: Vec<WashSaleLossEvent>,
}

/// Durable `0600` atomic store for trailing realized-loss events used by the IRS 30-day
/// wash-sale guard. Survives restarts; if corrupted or wiped, quarantines cleanly and
/// re-hydrates directly from broker `list_fills`.
#[derive(Debug)]
pub struct WashSaleLossStore {
    path: PathBuf,
    losses: Vec<WashSaleLossEvent>,
}

impl WashSaleLossStore {
    pub fn open_or_quarantine(vault_dir: &Path) -> (Self, Option<PathBuf>) {
        let path = vault_dir.join(WASH_SALE_LOSSES_FILE_NAME);
        let mut losses = Vec::new();
        let mut quarantined = None;
        match read_non_symlink_file(&path, "wash-sale loss ledger") {
            Ok(Some(raw)) => match serde_json::from_str::<PersistedWashSaleLosses>(&raw) {
                Ok(parsed) => {
                    losses = parsed.losses;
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
        (Self { path, losses }, quarantined)
    }

    pub fn merge_and_prune(&mut self, incoming: &[WashSaleLossEvent], now: chrono::DateTime<Utc>) {
        let mut changed = false;
        let mut seen: HashSet<(String, String, String)> = self
            .losses
            .iter()
            .map(|e| {
                (
                    e.fill_id.clone(),
                    e.symbol.clone(),
                    e.loss_executed_at_utc.clone(),
                )
            })
            .collect();
        for ev in incoming {
            if !ev.realized_pnl.is_negative() {
                continue;
            }
            let key = (
                ev.fill_id.clone(),
                ev.symbol.clone(),
                ev.loss_executed_at_utc.clone(),
            );
            if seen.insert(key) {
                self.losses.push(ev.clone());
                changed = true;
            }
        }
        let cutoff = now - chrono::Duration::days(35);
        let before_len = self.losses.len();
        self.losses.retain(|ev| {
            chrono::DateTime::parse_from_rfc3339(ev.loss_executed_at_utc.trim())
                .map(|dt| dt.with_timezone(&Utc) >= cutoff)
                .unwrap_or(false)
        });
        if self.losses.len() != before_len {
            changed = true;
        }
        if self.losses.len() > MAX_PERSISTED_WASH_SALE_LOSSES {
            self.losses
                .sort_by(|a, b| a.loss_executed_at_utc.cmp(&b.loss_executed_at_utc));
            let drop_n = self.losses.len() - MAX_PERSISTED_WASH_SALE_LOSSES;
            self.losses.drain(0..drop_n);
            changed = true;
        }
        if changed {
            let payload = PersistedWashSaleLosses {
                losses: self.losses.clone(),
            };
            if let Ok(bytes) = serde_json::to_vec_pretty(&payload) {
                let _ = atomic_write_0600_file(&self.path, &bytes);
            }
        }
    }

    pub fn snapshot(&self) -> Vec<WashSaleLossEvent> {
        self.losses.clone()
    }
}

fn current_ny_date() -> NaiveDate {
    Utc::now().with_timezone(&New_York).date_naive()
}

/// Optional TOML configuration file supporting risk overrides and external `plugin.json` manifests.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GatewayConfigFile {
    #[serde(default)]
    pub default_plugin: Option<String>,
    #[serde(default)]
    pub risk: Option<RiskPolicyConfig>,
    /// Paths to external `plugin.json` manifests (`stdio_protobuf`, `http_protobuf`, `cloudflare_worker`).
    #[serde(default)]
    pub plugin_manifests: Vec<PathBuf>,
    /// Inline external plugin manifests.
    #[serde(default)]
    pub plugins: Vec<PluginManifest>,
}

impl GatewayConfigFile {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, GatewayError> {
        let raw = fs::read_to_string(path.as_ref()).map_err(|e| {
            GatewayError::Validation(format!("failed reading gateway config file: {e}"))
        })?;
        toml::from_str(&raw)
            .map_err(|e| GatewayError::Validation(format!("invalid TOML config file: {e}")))
    }
}

/// Runtime server configuration for [`GatewayState`].
#[derive(Clone)]
pub struct GatewayServerConfig {
    pub bind_addr: String,
    pub environment: ExecutionEnvironment,
    pub live_locks: LiveSafetyLocks,
    pub risk_policy: RiskPolicyConfig,
    pub auth_token: Option<SecretString>,
    pub reject_forwarded_headers: bool,
    pub vault_dir: PathBuf,
    pub vault_primary_key: Option<SecretString>,
    pub vault_previous_keys: Vec<SecretString>,
    /// Optional loopback URL override for built-in Alpaca hot-reload during tests.
    pub alpaca_loopback_url: Option<String>,
    /// Optional loopback URL override for built-in Robinhood hot-reload during tests.
    pub robinhood_loopback_url: Option<String>,
    /// Enforce US market-hours session policy (`overnight`, `pre_market`, `after_hours`,
    /// `maintenance_break`, `closed`) during pre-trade Common Layer evaluation.
    /// Defaults to `true` in production and `false` in `test_paper` unless overridden
    /// or the active broker plugin injects an explicit test clock.
    pub enforce_market_hours: bool,
    /// Optional opt-in NotifyHub destination for real-time trade & guardrail push alerts.
    pub notify_hub: Option<NotifyHubConfig>,
    /// Optional opt-in Bark push destination (`QUANT_BARK_URL`, matching main Bark config).
    pub bark: Option<BarkConfig>,
    /// Programmatic fill callback URLs configured via `QUANT_GATEWAY_FILL_CALLBACK_URL`.
    pub fill_callback_urls: Vec<String>,
    /// Additional allowlisted internal hosts for plaintext `http://` fill callbacks.
    pub callback_allowed_hosts: Vec<String>,
    /// Bounded polling interval for the background fill watcher (default 10s).
    pub fill_poll_interval: Duration,
    /// Number of HTTP attempts for signed fill callback delivery (default 4).
    pub callback_retry_attempts: usize,
    /// Base delay for exponential-backoff fill callback retries (default 250ms).
    pub callback_retry_base_delay: Duration,
    /// Base delay for gateway-owned exit arming retries after transient broker 429/503/timeouts.
    pub exit_retry_base_delay: Duration,
    /// Hard ceiling for blocking broker `health()` checks on `GET /readyz` (strictly below k3s `timeoutSeconds: 5`).
    pub readyz_probe_timeout: Duration,
}

impl fmt::Debug for GatewayServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("environment", &self.environment)
            .field("live_locks", &self.live_locks)
            .field("has_auth_token", &self.auth_token.is_some())
            .field("reject_forwarded_headers", &self.reject_forwarded_headers)
            .field("vault_dir", &self.vault_dir)
            .field("has_vault_primary_key", &self.vault_primary_key.is_some())
            .finish()
    }
}

impl GatewayServerConfig {
    pub fn test_paper(vault_dir: PathBuf) -> Self {
        Self {
            bind_addr: "127.0.0.1:0".to_string(),
            environment: ExecutionEnvironment::Paper,
            live_locks: LiveSafetyLocks::default(),
            risk_policy: RiskPolicyConfig::default(),
            auth_token: None,
            reject_forwarded_headers: true,
            vault_dir,
            vault_primary_key: Some(SecretString::new("test-vault-master-key-0123456789")),
            vault_previous_keys: Vec::new(),
            alpaca_loopback_url: None,
            robinhood_loopback_url: None,
            enforce_market_hours: false,
            notify_hub: None,
            bark: None,
            fill_callback_urls: Vec::new(),
            callback_allowed_hosts: Vec::new(),
            fill_poll_interval: Duration::from_secs(DEFAULT_FILL_POLL_INTERVAL_SECS),
            callback_retry_attempts: DEFAULT_CALLBACK_RETRY_ATTEMPTS,
            callback_retry_base_delay: Duration::from_millis(DEFAULT_CALLBACK_RETRY_BASE_MS),
            exit_retry_base_delay: Duration::from_millis(DEFAULT_EXIT_RETRY_BASE_MS),
            readyz_probe_timeout: Duration::from_millis(DEFAULT_READYZ_PROBE_TIMEOUT_MS),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct AlertDestinationRuntime {
    status: AlertDestinationStatus,
    profile_id: String,
    #[serde(default = "default_paper_env")]
    vault_environment: ExecutionEnvironment,
}

fn default_paper_env() -> ExecutionEnvironment {
    ExecutionEnvironment::Paper
}

/// Shared state injected into all Axum route handlers.
pub struct GatewayState {
    pub config: GatewayServerConfig,
    pub registry: PluginRegistry,
    pub vault: WriteOnlyCredentialVault,
    pub kill_switch: RwLock<KillSwitchState>,
    pub preferences: RwLock<UserTradingPreferences>,
    pub risk_policy: RwLock<RiskPolicyConfig>,
    pub pending_approvals: RwLock<BTreeMap<String, PendingApprovalOrder>>,
    pub alerts: RwLock<TradeAlertLedger>,
    alert_destinations: RwLock<BTreeMap<String, AlertDestinationRuntime>>,
    alert_http: reqwest::Client,
    pub alert_dispatch_semaphore: Arc<Semaphore>,
    pub callback_http: reqwest::Client,
    pub callback_dispatch_semaphore: Arc<Semaphore>,
    pub fill_callbacks: FillCallbackRegistry,
    pub seen_fills: AsyncMutex<SeenFillStore>,
    pub exit_plans: AsyncMutex<GatewayExitPlanStore>,
    pub wash_sale_losses: AsyncMutex<WashSaleLossStore>,
    /// Serializes exit-arming mutations/broker calls per gateway (never acquires `order_gate_lock`).
    pub exit_arming_lock: AsyncMutex<()>,
    pub idempotency: AsyncMutex<IdempotencyLedger>,
    pub orders_today: AsyncMutex<(NaiveDate, usize)>,
    pub daily_pnl: RwLock<FixedDecimal>,
    /// Tracks fill IDs already observed via `list_fills` so newly arriving resting-order fills
    /// emit `OrderFilled` alerts exactly once without re-alerting historical fills after startup.
    seen_fill_ids: RwLock<(bool, HashSet<String>)>,
    /// Serializes order evaluation, replacement, approval, and submission so concurrent requests
    /// cannot race risk limits or Stage B approvals.
    pub order_gate_lock: AsyncMutex<()>,
    /// Latest broker readiness health snapshot recorded by `/readyz`, read lock-free/non-blocking by `/healthz`.
    cached_plugin_health: RwLock<Option<(String, HealthStatus, Instant)>>,
}

fn fail_closed_kill_switch(reason: &str) -> KillSwitchState {
    KillSwitchState {
        enabled: true,
        reason: reason.to_string(),
        allow_risk_reducing_closes: true,
        updated_at_utc: Utc::now().to_rfc3339(),
    }
}

impl GatewayState {
    pub fn new(
        config: GatewayServerConfig,
        registry: PluginRegistry,
    ) -> Result<Arc<Self>, GatewayError> {
        let vault = WriteOnlyCredentialVault::open(
            &config.vault_dir,
            config.vault_primary_key.clone(),
            config.vault_previous_keys.clone(),
        )?;

        let mut quarantined_files: Vec<PathBuf> = Vec::new();

        let prefs_path = config.vault_dir.join(PREFERENCES_FILE_NAME);
        let prefs = match UserTradingPreferences::load_file(&prefs_path) {
            Ok(Some(loaded)) => loaded,
            Ok(None) => UserTradingPreferences::from_risk_policy(&config.risk_policy),
            Err(GatewayError::Vault(msg)) if msg.contains("symlink") => {
                return Err(GatewayError::Vault(msg));
            }
            Err(_) => {
                if let Some(q) = quarantine_corrupt_file(&prefs_path) {
                    quarantined_files.push(q);
                }
                UserTradingPreferences::from_risk_policy(&config.risk_policy)
            }
        };
        let risk = prefs.to_risk_policy(config.environment);

        let kill_switch_path = config.vault_dir.join(KILL_SWITCH_FILE_NAME);
        // Never rename a broken halt away. A subsequent restart must see the same
        // evidence until an explicit operator reset replaces it atomically.
        let kill_switch: KillSwitchState =
            match read_non_symlink_file(&kill_switch_path, "kill switch state file") {
                Ok(Some(raw)) => serde_json::from_str(&raw).unwrap_or_else(|_| {
                    fail_closed_kill_switch("corrupt or unreadable kill_switch.json (fail-closed)")
                }),
                Ok(None) => {
                    let mut entries = fs::read_dir(&config.vault_dir)
                        .map_err(|e| GatewayError::Vault(format!("cannot inspect halt state: {e}")))?;
                    if entries.any(|entry| match entry {
                        Ok(e) => e.file_name().to_string_lossy().starts_with("kill_switch.json.corrupt."),
                        Err(_) => true,
                    }) {
                        fail_closed_kill_switch("previously quarantined halt requires manual reset")
                    } else {
                        KillSwitchState::default()
                    }
                }
                Err(GatewayError::Vault(msg)) if msg.contains("symlink") => {
                    return Err(GatewayError::Vault(msg));
                }
                Err(_) => fail_closed_kill_switch("corrupt or unreadable kill_switch.json (fail-closed)"),
            };

        let approvals_path = config.vault_dir.join(PENDING_APPROVALS_FILE_NAME);
        let pending_approvals: BTreeMap<String, PendingApprovalOrder> =
            match read_non_symlink_file(&approvals_path, "pending approvals file") {
                Ok(Some(raw)) => match serde_json::from_str(&raw) {
                    Ok(m) => m,
                    Err(_) => {
                        if let Some(q) = quarantine_corrupt_file(&approvals_path) {
                            quarantined_files.push(q);
                        }
                        BTreeMap::new()
                    }
                },
                Ok(None) => BTreeMap::new(),
                Err(GatewayError::Vault(msg)) if msg.contains("symlink") => {
                    return Err(GatewayError::Vault(msg));
                }
                Err(_) => {
                    if let Some(q) = quarantine_corrupt_file(&approvals_path) {
                        quarantined_files.push(q);
                    }
                    BTreeMap::new()
                }
            };

        let alert_dests_path = config.vault_dir.join(ALERT_DESTINATIONS_FILE_NAME);
        let alert_destinations: BTreeMap<String, AlertDestinationRuntime> =
            match read_non_symlink_file(&alert_dests_path, "alert destinations metadata file") {
                Ok(Some(raw)) => match serde_json::from_str(&raw) {
                    Ok(m) => m,
                    Err(_) => {
                        if let Some(q) = quarantine_corrupt_file(&alert_dests_path) {
                            quarantined_files.push(q);
                        }
                        BTreeMap::new()
                    }
                },
                Ok(None) => BTreeMap::new(),
                Err(GatewayError::Vault(msg)) if msg.contains("symlink") => {
                    return Err(GatewayError::Vault(msg));
                }
                Err(_) => {
                    if let Some(q) = quarantine_corrupt_file(&alert_dests_path) {
                        quarantined_files.push(q);
                    }
                    BTreeMap::new()
                }
            };

        let alert_http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!(
                "quantvibe-trade-gateway/{}",
                env!("CARGO_PKG_VERSION")
            ))
            .build()
            .map_err(|e| GatewayError::Unavailable(format!("alert HTTP client init failed: {e}")))?;

        let callback_http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!(
                "quantvibe-trade-gateway/{}",
                env!("CARGO_PKG_VERSION")
            ))
            .build()
            .map_err(|e| {
                GatewayError::Unavailable(format!("callback HTTP client init failed: {e}"))
            })?;

        let (fill_callbacks, quarantined_callbacks) = FillCallbackRegistry::new_with_quarantine(
            &config.vault_dir,
            &config.fill_callback_urls,
            config.callback_allowed_hosts.clone(),
        )?;
        let (seen_fills, quarantined_seen) = SeenFillStore::open_or_quarantine(&config.vault_dir);
        let (exit_plans, quarantined_plans) =
            GatewayExitPlanStore::open_or_quarantine(&config.vault_dir);
        let (wash_sale_losses, quarantined_wash) =
            WashSaleLossStore::open_or_quarantine(&config.vault_dir);
        for q in [
            quarantined_plans,
            quarantined_seen,
            quarantined_callbacks,
            quarantined_wash,
        ]
        .into_iter()
        .flatten()
        {
            quarantined_files.push(q);
        }

        let default_plugin = registry.default_plugin_id();
        let today = current_ny_date();
        let restored_budget = match read_non_symlink_file(
            &config.vault_dir.join(ORDER_COUNT_FILE), "daily order count",
        ) {
            Ok(None) => (today, 0),
            Ok(Some(raw)) => match serde_json::from_str::<(NaiveDate, usize)>(&raw) {
                Ok((date, count)) if date <= today => (date, count),
                _ => (today, usize::MAX),
            },
            Err(_) => (today, usize::MAX),
        };
        let state = Arc::new(Self {
            config,
            registry,
            vault,
            kill_switch: RwLock::new(kill_switch),
            preferences: RwLock::new(prefs),
            risk_policy: RwLock::new(risk),
            pending_approvals: RwLock::new(pending_approvals),
            alerts: RwLock::new(TradeAlertLedger::default()),
            alert_destinations: RwLock::new(alert_destinations),
            alert_http,
            alert_dispatch_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_ALERT_DISPATCHES)),
            callback_http,
            callback_dispatch_semaphore: Arc::new(Semaphore::new(
                MAX_CONCURRENT_CALLBACK_DISPATCHES,
            )),
            fill_callbacks,
            seen_fills: AsyncMutex::new(seen_fills),
            exit_plans: AsyncMutex::new(exit_plans),
            wash_sale_losses: AsyncMutex::new(wash_sale_losses),
            exit_arming_lock: AsyncMutex::new(()),
            idempotency: AsyncMutex::new(IdempotencyLedger::default()),
            orders_today: AsyncMutex::new(restored_budget),
            daily_pnl: RwLock::new(FixedDecimal::ZERO),
            seen_fill_ids: RwLock::new((false, HashSet::new())),
            order_gate_lock: AsyncMutex::new(()),
            cached_plugin_health: RwLock::new(None),
        });

        for qpath in quarantined_files {
            state.emit_alert(
                TradeAlertKind::BrokerUnavailable,
                &default_plugin,
                None,
                None,
                None,
                None,
                format!(
                    "[state_corrupt_quarantined] corrupt gateway state file quarantined to {}; continuing cleanly from broker truth (no holdings sold)",
                    qpath
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "corrupt.state".to_string())
                ),
            );
        }

        Ok(state)
    }

    /// Record the most recent broker readiness snapshot for non-blocking `/healthz` reporting.
    pub fn record_plugin_health(&self, plugin_id: &str, status: HealthStatus) {
        if let Ok(mut guard) = self.cached_plugin_health.write() {
            *guard = Some((plugin_id.to_string(), status, Instant::now()));
        }
    }

    /// Clear any cached readiness status (for instance after hot-reloading broker credentials).
    pub fn invalidate_cached_plugin_health(&self) {
        if let Ok(mut guard) = self.cached_plugin_health.write() {
            *guard = None;
        }
    }

    /// Read the most recent readiness snapshot for `plugin_id` if still fresh.
    pub fn cached_plugin_health(&self, plugin_id: &str) -> Option<HealthStatus> {
        let guard = self.cached_plugin_health.read().ok()?;
        let (cached_id, status, checked_at) = guard.as_ref()?;
        if cached_id == plugin_id && checked_at.elapsed() <= PLUGIN_HEALTH_CACHE_TTL {
            Some(status.clone())
        } else {
            None
        }
    }

    fn persist_kill_switch(&self, ks: &KillSwitchState) -> Result<(), GatewayError> {
        let bytes = serde_json::to_vec_pretty(ks)
            .map_err(|e| GatewayError::Vault(format!("failed serializing kill_switch: {e}")))?;
        atomic_write_0600_file(&self.config.vault_dir.join(KILL_SWITCH_FILE_NAME), &bytes)
    }

    fn persist_approvals_map(
        &self,
        map: &BTreeMap<String, PendingApprovalOrder>,
    ) -> Result<(), GatewayError> {
        let bytes = serde_json::to_vec_pretty(map).map_err(|e| {
            GatewayError::Vault(format!("failed serializing pending_approvals: {e}"))
        })?;
        atomic_write_0600_file(
            &self.config.vault_dir.join(PENDING_APPROVALS_FILE_NAME),
            &bytes,
        )
    }

    fn persist_alert_destinations_map(
        &self,
        map: &BTreeMap<String, AlertDestinationRuntime>,
    ) -> Result<(), GatewayError> {
        let bytes = serde_json::to_vec_pretty(map).map_err(|e| {
            GatewayError::Vault(format!("failed serializing alert_destinations: {e}"))
        })?;
        atomic_write_0600_file(
            &self.config.vault_dir.join(ALERT_DESTINATIONS_FILE_NAME),
            &bytes,
        )
    }

    /// Return current day's order count, automatically resetting when the `America/New_York`
    /// trading calendar date rolls over.
    pub async fn current_orders_today(&self) -> usize {
        let today = current_ny_date();
        let mut guard = self.orders_today.lock().await;
        if guard.0 != today {
            guard.0 = today;
            guard.1 = 0;
        }
        guard.1
    }

    /// Reserve before sending. Ambiguous deliveries continue to consume budget.
    pub async fn increment_orders_today(&self) -> Result<(), GatewayError> {
        let today = current_ny_date();
        let mut guard = self.orders_today.lock().await;
        let count = if guard.0 == today { guard.1 } else { 0 };
        let next = (today, count.checked_add(1)
            .ok_or_else(|| GatewayError::Vault("daily order budget unavailable".into()))?);
        let bytes = serde_json::to_vec(&next)
            .map_err(|e| GatewayError::Vault(format!("daily order budget: {e}")))?;
        atomic_write_0600_file(&self.config.vault_dir.join(ORDER_COUNT_FILE), &bytes)?;
        *guard = next;
        Ok(())
    }

    /// Compute conservative intraday daily PnL from live broker `account.equity - account.last_equity`
    /// combined with any explicit gateway daily PnL ledger floor.
    pub fn effective_daily_pnl(&self, account: &Account) -> FixedDecimal {
        let override_pnl = self.daily_pnl.read().map(|g| *g).unwrap_or(FixedDecimal::ZERO);
        let broker_pnl = account
            .last_equity
            .filter(|le| le.is_positive())
            .and_then(|le| account.equity.checked_sub(le).ok());
        match broker_pnl {
            Some(bp) if override_pnl.is_negative() => bp.min_val(override_pnl),
            Some(bp) => bp,
            None => override_pnl,
        }
    }

    /// Returns `true` when `plugin_id` is reserved for internal gateway alert vault storage.
    pub fn is_reserved_credential_plugin(plugin_id: &str) -> bool {
        plugin_id.trim().eq_ignore_ascii_case(ALERT_VAULT_PLUGIN_ID)
    }

    /// Fail-closed pre-write validation of broker credentials so malformed or prefix-mismatched
    /// keys are rejected BEFORE anything is written to the encrypted vault file.
    pub fn validate_broker_credentials_request(
        &self,
        req: &SaveCredentialsRequest,
    ) -> Result<(), GatewayError> {
        let plugin_id = validate_profile_id(&req.plugin_id)?;
        if Self::is_reserved_credential_plugin(&plugin_id) {
            return Err(GatewayError::Validation(
                "plugin_id \"alert_destination\" is reserved; use POST /v1/alerts/destinations"
                    .to_string(),
            ));
        }
        let get_trimmed = |key: &str| -> String {
            req.fields
                .get(key)
                .map(|s| s.expose_secret().trim().to_string())
                .unwrap_or_default()
        };
        match plugin_id.as_str() {
            "alpaca" => {
                let api_key = get_trimmed("api_key");
                let api_secret = get_trimmed("api_secret");
                let _ = AlpacaCredentials::new(req.environment, api_key, api_secret)?;
            }
            "robinhood" => {
                let tok = get_trimmed("access_token");
                let k = get_trimmed("api_key");
                let pk = get_trimmed("private_key_b64");
                if !tok.is_empty() {
                    let _ = RobinhoodAuth::oauth(tok)?;
                } else if !k.is_empty() || !pk.is_empty() {
                    let _ = RobinhoodAuth::api_key_pair(k, pk)?;
                } else {
                    return Err(GatewayError::Auth(
                        "Robinhood credentials require either `access_token` or (`api_key` + `private_key_b64`)"
                            .to_string(),
                    ));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Return metadata-only broker credential statuses (excluding internal alert destination records).
    pub fn list_broker_credential_statuses(&self) -> Vec<CredentialStatus> {
        self.vault
            .list_statuses()
            .into_iter()
            .filter(|s| !Self::is_reserved_credential_plugin(&s.plugin_id))
            .collect()
    }

    /// Return metadata-only broker credential status for a single profile (excluding alert secrets).
    pub fn get_broker_credential_status(&self, profile_id: &str) -> Option<CredentialStatus> {
        self.vault
            .get_status(profile_id)
            .filter(|s| !Self::is_reserved_credential_plugin(&s.plugin_id))
    }

    /// Scrub any error or alert text against all active vault secrets + gateway auth token + DLP rules.
    pub fn scrub_error_text(&self, raw: &str) -> String {
        let mut secrets: Vec<SecretString> = self.vault.dlp_scrub_secrets();
        if let Some(ref tok) = self.config.auth_token {
            secrets.push(tok.clone());
        }
        if let Some(ref vk) = self.config.vault_primary_key {
            secrets.push(vk.clone());
        }
        let refs: Vec<&str> = secrets.iter().map(SecretString::expose_secret).collect();
        redact_secrets(raw, &refs)
    }

    pub fn current_kill_switch(&self) -> KillSwitchState {
        self.kill_switch.read().map(|g| g.clone()).unwrap_or_else(|_| {
            fail_closed_kill_switch("kill switch lock poisoned (fail-closed)")
        })
    }

    /// Drain submissions and automatic exit mutations before acknowledging the halt.
    pub async fn update_kill_switch(
        &self,
        enabled: bool,
        reason: String,
        allow_risk_reducing_closes: bool,
    ) -> Result<KillSwitchState, GatewayError> {
        let _orders = self.order_gate_lock.lock().await;
        let _exits = self.exit_arming_lock.lock().await;
        self.set_kill_switch(enabled, reason, allow_risk_reducing_closes)
    }

    pub fn set_kill_switch(
        &self,
        enabled: bool,
        reason: String,
        allow_risk_reducing_closes: bool,
    ) -> Result<KillSwitchState, GatewayError> {
        let next = KillSwitchState {
            enabled,
            reason: self.scrub_error_text(reason.trim()),
            allow_risk_reducing_closes,
            updated_at_utc: Utc::now().to_rfc3339(),
        };
        {
            let mut g = self
                .kill_switch
                .write()
                .map_err(|_| GatewayError::Vault("kill switch lock poisoned".into()))?;
            self.persist_kill_switch(&next)?;
            *g = next.clone();
        }
        if next.enabled {
            self.emit_alert(
                TradeAlertKind::KillSwitchTripped,
                &self.registry.default_plugin_id(),
                None,
                None,
                None,
                None,
                format!(
                    "Kill switch ARMED (allow_risk_reducing_closes={}): {}",
                    next.allow_risk_reducing_closes,
                    if next.reason.is_empty() {
                        "operator halt"
                    } else {
                        next.reason.as_str()
                    }
                ),
            );
        }
        Ok(next)
    }

    pub fn current_preferences(&self) -> UserTradingPreferences {
        self.preferences
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Validate, persist (`0600`), and atomically activate updated [`UserTradingPreferences`].
    ///
    /// Lock ordering: always `preferences` then `risk_policy`, held across atomic disk persistence
    /// so concurrent updates cannot reorder disk vs in-memory state.
    pub fn update_preferences(
        &self,
        mut prefs: UserTradingPreferences,
    ) -> Result<UserTradingPreferences, GatewayError> {
        prefs.validate()?;
        prefs.updated_at_utc = Utc::now().to_rfc3339();
        let prefs_path = self.config.vault_dir.join(PREFERENCES_FILE_NAME);
        let updated_risk = prefs.to_risk_policy(self.config.environment);
        let mut prefs_guard = self
            .preferences
            .write()
            .map_err(|_| GatewayError::Vault("preferences lock poisoned".into()))?;
        let mut risk_guard = self
            .risk_policy
            .write()
            .map_err(|_| GatewayError::Vault("risk policy lock poisoned".into()))?;
        prefs.save_file_atomic(&prefs_path)?;
        *prefs_guard = prefs.clone();
        *risk_guard = updated_risk;
        Ok(prefs)
    }

    pub fn current_risk_policy(&self) -> RiskPolicyConfig {
        self.risk_policy
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.config.risk_policy.clone())
    }

    /// Reconstruct active 30-day IRS wash-sale cooldowns directly from live broker fill history
    /// merged with the durable local loss ledger (survives restarts, DB wipes, and corrupt state).
    pub async fn active_wash_sale_cooldowns(&self, fills: &[Fill]) -> Vec<WashSaleCooldown> {
        let now = Utc::now();
        let fresh_losses = extract_realized_loss_events_from_fills(fills);
        let persisted = {
            let mut store = self.wash_sale_losses.lock().await;
            store.merge_and_prune(&fresh_losses, now);
            store.snapshot()
        };
        reconstruct_wash_sale_cooldowns(fills, &persisted, now)
    }

    /// Find an already-queued Stage B pending approval matching `(plugin_id, client_order_id)`
    /// so idempotent retries never create duplicate pending approvals.
    pub fn find_pending_approval_by_client_id(
        &self,
        plugin_id: &str,
        client_order_id: &str,
    ) -> Option<PendingApprovalOrder> {
        let guard = self.pending_approvals.read().ok()?;
        guard
            .values()
            .find(|p| {
                p.status == ApprovalStatus::Pending
                    && p.plugin_id == plugin_id
                    && p.request.client_order_id == client_order_id
            })
            .cloned()
    }

    /// Record a Stage B pending approval order inside the gateway queue (persisted atomically at `0600`).
    pub fn enqueue_pending_approval(
        &self,
        plugin_id: &str,
        canonical_symbol: String,
        estimated_notional: Option<FixedDecimal>,
        reason: String,
        request: OrderRequest,
    ) -> Result<PendingApprovalOrder, GatewayError> {
        let approval = {
            let mut g = self
                .pending_approvals
                .write()
                .map_err(|_| GatewayError::Vault("approval queue lock poisoned".into()))?;
            if let Some(existing) = g
                .values()
                .find(|p| {
                    p.status == ApprovalStatus::Pending
                        && p.plugin_id == plugin_id
                        && p.request.client_order_id == request.client_order_id
                })
                .cloned()
            {
                return Ok(existing);
            }
            let approval = PendingApprovalOrder {
                approval_id: format!("apr-{}", Uuid::new_v4()),
                plugin_id: plugin_id.to_string(),
                environment: self.config.environment,
                canonical_symbol: canonical_symbol.clone(),
                estimated_notional,
                reason: self.scrub_error_text(&reason),
                status: ApprovalStatus::Pending,
                created_at_utc: Utc::now().to_rfc3339(),
                resolved_at_utc: None,
                resolution_note: None,
                broker_order_id: None,
                request,
            };
            let mut next = g.clone();
            next.insert(approval.approval_id.clone(), approval.clone());
            prune_resolved_approvals(&mut next);
            self.persist_approvals_map(&next)?;
            *g = next;
            approval
        };
        self.emit_alert(
            TradeAlertKind::OrderPendingApproval,
            plugin_id,
            Some(canonical_symbol),
            Some(approval.request.client_order_id.clone()),
            None,
            estimated_notional,
            format!(
                "Order {} queued for Stage B approval ({}): {}",
                approval.approval_id, approval.request.client_order_id, approval.reason
            ),
        );
        Ok(approval)
    }

    pub fn list_approvals(&self) -> Vec<PendingApprovalOrder> {
        let Ok(g) = self.pending_approvals.read() else {
            return Vec::new();
        };
        g.values().cloned().collect()
    }

    pub fn get_approval(&self, approval_id: &str) -> Option<PendingApprovalOrder> {
        self.pending_approvals
            .read()
            .ok()?
            .get(approval_id.trim())
            .cloned()
    }

    pub fn resolve_approval(
        &self,
        approval_id: &str,
        status: ApprovalStatus,
        note: Option<String>,
        broker_order_id: Option<String>,
    ) -> Result<PendingApprovalOrder, GatewayError> {
        let mut guard = self
            .pending_approvals
            .write()
            .map_err(|_| GatewayError::Vault("approval queue lock poisoned".into()))?;
        let mut next = guard.clone();
        let resolved = {
            let item = next.get_mut(approval_id.trim()).ok_or_else(|| {
                GatewayError::NotFound(format!("approval {approval_id:?} not found"))
            })?;
            if item.status != ApprovalStatus::Pending {
                return Err(GatewayError::Conflict(format!(
                    "approval {approval_id:?} is already resolved ({:?})",
                    item.status
                )));
            }
            item.status = status;
            item.resolved_at_utc = Some(Utc::now().to_rfc3339());
            item.resolution_note = note.map(|n| self.scrub_error_text(&n));
            item.broker_order_id = broker_order_id;
            item.clone()
        };
        prune_resolved_approvals(&mut next);
        self.persist_approvals_map(&next)?;
        *guard = next;
        Ok(resolved)
    }

    /// Save a write-only alert destination (webhook URL + optional bearer token) into the encrypted `0600` vault.
    pub fn save_alert_destination(
        &self,
        req: SaveAlertDestinationRequest,
    ) -> Result<AlertDestinationStatus, GatewayError> {
        let dest_id = validate_profile_id(&req.destination_id)?;
        let validated_url =
            validate_alert_destination_url(req.endpoint_url.expose_secret(), req.allow_loopback_http)?;

        let mut fields = BTreeMap::new();
        fields.insert("endpoint_url".to_string(), SecretString::new(validated_url));
        if let Some(tok) = req.bearer_token.filter(|t| !t.is_empty()) {
            fields.insert("bearer_token".to_string(), tok);
        }

        let profile_id = format!("alert-{dest_id}");
        let vault_env = self.config.environment;
        let vault_status = self.vault.save_credentials(SaveCredentialsRequest {
            profile_id: profile_id.clone(),
            plugin_id: ALERT_VAULT_PLUGIN_ID.to_string(),
            environment: vault_env,
            fields,
        })?;

        let status = AlertDestinationStatus {
            destination_id: dest_id.clone(),
            kind: req.kind,
            enabled: req.enabled,
            configured: vault_status.configured,
            write_only: true,
            revealable: false,
            updated_at_utc: vault_status.updated_at_utc,
        };
        {
            let mut g = self
                .alert_destinations
                .write()
                .map_err(|_| GatewayError::Vault("alert destinations lock poisoned".into()))?;
            let mut next = g.clone();
            next.insert(
                dest_id,
                AlertDestinationRuntime {
                    status: status.clone(),
                    profile_id,
                    vault_environment: vault_env,
                },
            );
            self.persist_alert_destinations_map(&next)?;
            *g = next;
        }
        Ok(status)
    }

    pub fn list_alert_destination_statuses(&self) -> Vec<AlertDestinationStatus> {
        let Ok(g) = self.alert_destinations.read() else {
            return Vec::new();
        };
        g.values().map(|r| r.status.clone()).collect()
    }

    /// Record a secret-redacted [`TradeAlert`] in the local ledger and dispatch asynchronously
    /// to any enabled write-only webhook / NotifyHub Protobuf destinations.
    #[allow(clippy::too_many_arguments)]
    pub fn emit_alert(
        &self,
        kind: TradeAlertKind,
        plugin_id: &str,
        symbol: Option<String>,
        client_order_id: Option<String>,
        broker_order_id: Option<String>,
        notional: Option<FixedDecimal>,
        detail: String,
    ) -> TradeAlert {
        let clean_detail = self.scrub_error_text(&detail);
        let raw_alert = TradeAlert {
            alert_id: format!("alt-{}", Uuid::new_v4()),
            kind,
            plugin_id: plugin_id.to_string(),
            environment: self.config.environment,
            symbol,
            client_order_id,
            broker_order_id,
            notional,
            detail: clean_detail,
            occurred_at_utc: Utc::now().to_rfc3339(),
        };

        let stored = if let Ok(mut ledger) = self.alerts.write() {
            ledger.push(raw_alert.clone(), &[])
        } else {
            raw_alert
        };

        // Best-effort async delivery to enabled write-only destinations (never blocks trade path).
        let dests: Vec<AlertDestinationRuntime> = self
            .alert_destinations
            .read()
            .map(|g| g.values().filter(|d| d.status.enabled).cloned().collect())
            .unwrap_or_default();

        for dest in dests {
            if let Ok(secrets) = self.vault.load_for_execution(
                &dest.profile_id,
                ALERT_VAULT_PLUGIN_ID,
                dest.vault_environment,
            ) {
                let Some(url_secret) = secrets.get("endpoint_url").cloned() else {
                    continue;
                };
                let Ok(permit) = Arc::clone(&self.alert_dispatch_semaphore).try_acquire_owned()
                else {
                    tracing::warn!(
                        alert_id = %stored.alert_id,
                        destination_id = %dest.status.destination_id,
                        "alert delivery concurrency cap reached; dropping best-effort destination dispatch"
                    );
                    continue;
                };
                let bearer_opt = secrets.get("bearer_token").cloned();
                let http = self.alert_http.clone();
                let alert_clone = stored.clone();
                let kind = dest.status.kind;
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut headers = HeaderMap::new();
                    if let Some(tok) = bearer_opt {
                        if let Ok(mut val) =
                            HeaderValue::from_str(&format!("Bearer {}", tok.expose_secret()))
                        {
                            val.set_sensitive(true);
                            headers.insert(AUTHORIZATION, val);
                        }
                    }
                    match kind {
                        AlertDestinationKind::WebhookJson => {
                            headers.insert(
                                CONTENT_TYPE,
                                HeaderValue::from_static("application/json"),
                            );
                            let _ = http
                                .post(url_secret.expose_secret())
                                .headers(headers)
                                .json(&alert_clone)
                                .send()
                                .await;
                        }
                        AlertDestinationKind::NotifyhubProtobuf => {
                            headers.insert(
                                CONTENT_TYPE,
                                HeaderValue::from_static(CONTENT_TYPE_PROTOBUF),
                            );
                            let proto = ProtoTradeAlert::from(&alert_clone);
                            let _ = http
                                .post(url_secret.expose_secret())
                                .headers(headers)
                                .body(encode_proto(&proto))
                                .send()
                                .await;
                        }
                    }
                });
            }
        }

        // Best-effort async delivery to opt-in NotifyHub (gRPC-Web/JSON + HMAC) when configured.
        if let Some(nh_cfg) = self.config.notify_hub.clone() {
            if let Ok(permit) = Arc::clone(&self.alert_dispatch_semaphore).try_acquire_owned() {
                let http = self.alert_http.clone();
                let alert_clone = stored.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let receipt = dispatch_trade_alert(&http, &nh_cfg, &alert_clone).await;
                    if receipt.ok {
                        tracing::info!(
                            alert_id = %alert_clone.alert_id,
                            kind = alert_clone.kind.as_str(),
                            transport = %receipt.transport,
                            detail = %receipt.detail,
                            "dispatched trade gateway alert via NotifyHub"
                        );
                    } else {
                        tracing::warn!(
                            alert_id = %alert_clone.alert_id,
                            kind = alert_clone.kind.as_str(),
                            transport = %receipt.transport,
                            detail = %receipt.detail,
                            "NotifyHub trade gateway alert delivery failed"
                        );
                    }
                });
            } else {
                tracing::warn!(
                    alert_id = %stored.alert_id,
                    "alert delivery concurrency cap reached; dropping best-effort NotifyHub dispatch"
                );
            }
        }

        // Best-effort async delivery to opt-in Bark (`QUANT_BARK_URL`) when configured.
        if let Some(bark_cfg) = self.config.bark.clone() {
            if let Ok(permit) = Arc::clone(&self.alert_dispatch_semaphore).try_acquire_owned() {
                let http = self.alert_http.clone();
                let alert_clone = stored.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let receipt = dispatch_bark_alert(&http, &bark_cfg, &alert_clone).await;
                    if receipt.ok {
                        tracing::info!(
                            alert_id = %alert_clone.alert_id,
                            kind = alert_clone.kind.as_str(),
                            detail = %receipt.detail,
                            "dispatched trade gateway alert via Bark"
                        );
                    } else {
                        tracing::warn!(
                            alert_id = %alert_clone.alert_id,
                            kind = alert_clone.kind.as_str(),
                            detail = %receipt.detail,
                            "Bark trade gateway alert delivery failed"
                        );
                    }
                });
            } else {
                tracing::warn!(
                    alert_id = %stored.alert_id,
                    "alert delivery concurrency cap reached; dropping best-effort Bark dispatch"
                );
            }
        }

        stored
    }

    /// Observe fills returned from `list_fills` and emit `OrderFilled` alerts for newly arrived
    /// fills (primed silently on the first poll after startup to avoid re-alerting history).
    pub fn observe_polled_fills(&self, plugin_id: &str, fills: &[Fill]) {
        let mut newly_filled: Vec<Fill> = Vec::new();
        if let Ok(mut guard) = self.seen_fill_ids.write() {
            let (primed, ref mut seen) = *guard;
            if !primed {
                for f in fills {
                    if !f.id.trim().is_empty() {
                        seen.insert(f.id.clone());
                    }
                }
                guard.0 = true;
                return;
            }
            for f in fills {
                if f.id.trim().is_empty() {
                    continue;
                }
                if seen.insert(f.id.clone()) {
                    newly_filled.push(f.clone());
                }
            }
            if seen.len() > 2048 {
                seen.clear();
                for f in fills {
                    if !f.id.trim().is_empty() {
                        seen.insert(f.id.clone());
                    }
                }
            }
        }
        for f in newly_filled {
            let notional = f.qty.checked_mul(f.price).ok();
            let detail = format!(
                "{} {} {} @ ${} (fill_id={})",
                f.side.as_str().to_ascii_uppercase(),
                f.qty,
                f.symbol,
                f.price,
                f.id
            );
            self.emit_alert(
                TradeAlertKind::OrderFilled,
                plugin_id,
                Some(f.symbol),
                None,
                Some(f.order_id),
                notional,
                detail,
            );
        }
    }

    /// Synchronously test configured push alert destinations (NotifyHub and/or Bark).
    pub async fn send_test_push_alerts(
        &self,
        message: Option<&str>,
    ) -> Result<Vec<NotifyHubDeliveryReceipt>, GatewayError> {
        if self.config.notify_hub.is_none() && self.config.bark.is_none() {
            return Err(GatewayError::Validation(
                "No push alert destination configured on this trade gateway (set QUANT_NOTIFY_HUB_API_KEY and/or QUANT_BARK_URL)"
                    .to_string(),
            ));
        }
        let detail = message
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Test notification from QuantVibe Trade Gateway")
            .to_string();
        let test_alert = TradeAlert {
            alert_id: format!("alt-test-{}", Uuid::new_v4()),
            kind: TradeAlertKind::OrderSubmitted,
            plugin_id: self.registry.default_plugin_id().to_string(),
            environment: self.config.environment,
            symbol: Some("SYSTEM".to_string()),
            client_order_id: None,
            broker_order_id: None,
            notional: None,
            detail: self.scrub_error_text(&detail),
            occurred_at_utc: Utc::now().to_rfc3339(),
        };
        let mut receipts = Vec::new();
        if let Some(ref nh_cfg) = self.config.notify_hub {
            receipts.push(dispatch_trade_alert(&self.alert_http, nh_cfg, &test_alert).await);
        }
        if let Some(ref bark_cfg) = self.config.bark {
            receipts.push(dispatch_bark_alert(&self.alert_http, bark_cfg, &test_alert).await);
        }
        Ok(receipts)
    }

    pub fn list_alerts(&self, limit: usize) -> Vec<TradeAlert> {
        self.alerts
            .read()
            .map(|g| g.list(limit))
            .unwrap_or_default()
    }

    /// Attempt to hot-activate a built-in broker plugin from newly saved write-only vault credentials.
    pub fn try_activate_builtin_from_vault(
        &self,
        profile_id: &str,
        plugin_id: &str,
        environment: ExecutionEnvironment,
    ) -> Result<bool, GatewayError> {
        if environment != self.config.environment {
            return Ok(false);
        }
        if environment.is_live() && !self.config.live_locks.is_live_unlocked() {
            return Ok(false);
        }

        match plugin_id {
            "alpaca" => {
                let secrets = self
                    .vault
                    .load_for_execution(profile_id, "alpaca", environment)?;
                let api_key = secrets
                    .get("api_key")
                    .map(SecretString::expose_secret)
                    .unwrap_or("");
                let api_secret = secrets
                    .get("api_secret")
                    .map(SecretString::expose_secret)
                    .unwrap_or("");
                if api_key.is_empty() || api_secret.is_empty() {
                    return Ok(false);
                }
                let creds = AlpacaCredentials::new(environment, api_key, api_secret)?;
                let mut cfg = AlpacaPluginConfig::new(environment, creds, self.config.live_locks);
                if let Some(ref url) = self.config.alpaca_loopback_url {
                    cfg = cfg.with_loopback_url(url);
                }
                let plugin = AlpacaPlugin::new(cfg)?;
                self.registry.register(Arc::new(plugin))?;
                self.invalidate_cached_plugin_health();
                Ok(true)
            }
            "robinhood" => {
                let secrets =
                    self.vault
                        .load_for_execution(profile_id, "robinhood", environment)?;
                let auth = if let Some(tok) = secrets.get("access_token") {
                    RobinhoodAuth::oauth(tok.expose_secret())?
                } else if let (Some(k), Some(pk)) =
                    (secrets.get("api_key"), secrets.get("private_key_b64"))
                {
                    RobinhoodAuth::api_key_pair(k.expose_secret(), pk.expose_secret())?
                } else {
                    return Ok(false);
                };
                let mut cfg =
                    RobinhoodPluginConfig::new(environment, auth, self.config.live_locks);
                if let Some(acct_num) = secrets.get("account_number") {
                    cfg = cfg.with_account_number(acct_num.expose_secret());
                }
                if let Some(ref url) = self.config.robinhood_loopback_url {
                    cfg = cfg.with_loopback_url(url);
                }
                let plugin = RobinhoodPlugin::new(cfg)?;
                self.registry.register(Arc::new(plugin))?;
                self.invalidate_cached_plugin_health();
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateway_core::{OrderClass, OrderSide, OrderType, TimeInForce};

    #[test]
    fn prune_resolved_approvals_bounds_history_and_keeps_pending() {
        let mut map = BTreeMap::new();
        let make = |id: &str, status: ApprovalStatus, ts: &str| PendingApprovalOrder {
            approval_id: id.to_string(),
            plugin_id: "alpaca".to_string(),
            environment: ExecutionEnvironment::Paper,
            canonical_symbol: "AAPL".to_string(),
            estimated_notional: None,
            reason: "test".to_string(),
            status,
            created_at_utc: ts.to_string(),
            resolved_at_utc: (status != ApprovalStatus::Pending).then(|| ts.to_string()),
            resolution_note: None,
            broker_order_id: None,
            request: OrderRequest {
                client_order_id: format!("cid-{id}"),
                plugin_id: None,
                symbol: "AAPL".to_string(),
                asset_class: None,
                side: OrderSide::Buy,
                order_type: OrderType::Limit,
                order_class: OrderClass::Simple,
                time_in_force: TimeInForce::Day,
                qty: Some(FixedDecimal::ONE),
                notional: None,
                limit_price: Some(FixedDecimal::HUNDRED),
                stop_price: None,
                trail_price: None,
                trail_percent: None,
                extended_hours: false,
                position_intent: None,
                take_profit: None,
                stop_loss: None,
                reference_price: None,
                extra: BTreeMap::new(),
            },
        };
        map.insert("apr-pending".into(), make("apr-pending", ApprovalStatus::Pending, "2026-01-01T00:00:00Z"));
        for i in 0..(MAX_RESOLVED_PENDING_APPROVALS + 25) {
            let id = format!("apr-res-{i:04}");
            let ts = format!("2026-01-01T00:{:02}:{:02}Z", i / 60, i % 60);
            map.insert(id.clone(), make(&id, ApprovalStatus::Approved, &ts));
        }
        prune_resolved_approvals(&mut map);
        assert_eq!(map.len(), MAX_RESOLVED_PENDING_APPROVALS + 1);
        assert!(map.contains_key("apr-pending"));
        assert!(!map.contains_key("apr-res-0000"));
        assert!(!map.contains_key("apr-res-0024"));
        assert!(map.contains_key("apr-res-0025"));
    }
}
