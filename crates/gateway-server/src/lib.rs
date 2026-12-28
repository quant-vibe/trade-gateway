//! Pure-Rust QuantVibe Trade API Gateway server library.
//!
//! Exposes [`GatewayState`], [`build_router`], and configuration loaders so both the
//! `quantvibe-trade-gateway` binary and integration tests share the exact same HTTP router,
//! middleware stack, policy engine, and write-only vault.

pub mod exit_arming;
pub mod fill_watcher;
pub mod notify_hub;
pub mod routes;
pub mod state;
mod submission;
pub mod ui;

pub use exit_arming::{
    arm_exit_on_fill_event, arm_or_upsize_exit_for_plan,
    deterministic_gateway_exit_client_order_id, quarantine_corrupt_file,
    reconcile_exit_plans_for_plugin, GatewayExitPlanStatus, GatewayExitPlanStore,
    GatewayPendingExitPlan, DEFAULT_EXIT_RETRY_BASE_MS, PENDING_EXIT_PLANS_FILE_NAME,
};
pub use fill_watcher::{
    sign_fill_callback_payload, spawn_fill_watcher, validate_fill_callback_url,
    verify_fill_callback_signature, FillCallbackRegistry, FillCallbackStatus,
    DEFAULT_CALLBACK_RETRY_ATTEMPTS, DEFAULT_CALLBACK_RETRY_BASE_MS,
    DEFAULT_FILL_POLL_INTERVAL_SECS, HEADER_GATEWAY_SIGNATURE, HEADER_GATEWAY_TIMESTAMP,
};
pub use notify_hub::{BarkConfig, NotifyHubConfig, NotifyHubDeliveryReceipt, NotifyHubTransport};
pub use routes::build_router;
pub use state::{
    GatewayConfigFile, GatewayServerConfig, GatewayState, DEFAULT_READYZ_PROBE_TIMEOUT_MS,
};
