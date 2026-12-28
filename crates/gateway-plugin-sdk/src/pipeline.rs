//! Non-bypassable **Two-Layer Order Validation & Enforcement Pipeline**.
//!
//! 1. **Layer 1 — Common Gateway Enforcement (`gateway-core`)**: Always executes FIRST before any
//!    broker validation, customization, or wire submission hook is called.
//! 2. **Layer 2 — Broker Plugin Validation & Customization (`BrokerPlugin`)**: Runs additive
//!    broker-specific validation (`validate_broker_order`) and wire formatting (`customize_wire_order`).
//! 3. **Anti-Weakening Invariant Guard**: Verifies that Layer 2 NEVER mutated any common-layer
//!    risk field (canonical symbol, side, qty, notional, prices, extended_hours, client_order_id,
//!    order_class, position_intent).

use crate::contract::BrokerPlugin;
use gateway_core::{
    canonical_symbol_eq, evaluate_pre_trade_policy, GatewayError, Order, OrderRequest,
    PolicyContext, PolicyDecision,
};

/// Result of running the two-layer order pipeline.
#[derive(Debug)]
pub enum PipelineOutcome {
    /// Rejected by Layer 1 (Common Policy) before reaching any broker plugin hook.
    RejectedByCommonPolicy(PolicyDecision),
    /// Passed Layer 1 hard caps, but held in Stage B pending operator approval queue.
    PendingApproval(PolicyDecision),
    /// Executed cleanly through both Layer 1 and Layer 2.
    Submitted {
        decision: PolicyDecision,
        customized_request: Box<OrderRequest>,
        order: Box<Order>,
    },
}

/// Fail-closed guard proving that a broker plugin's validation/customization hooks did NOT weaken
/// or mutate any common-layer validated risk parameter.
pub fn enforce_no_policy_weakening(
    original: &OrderRequest,
    candidate: &OrderRequest,
) -> Result<(), GatewayError> {
    if !canonical_symbol_eq(&original.symbol, &candidate.symbol) {
        return Err(GatewayError::PolicyRejected(format!(
            "plugin attempted to alter canonical symbol ({:?} -> {:?}); blocked fail-closed",
            original.symbol, candidate.symbol
        )));
    }
    if original.side != candidate.side {
        return Err(GatewayError::PolicyRejected(
            "plugin attempted to alter order side; blocked fail-closed".to_string(),
        ));
    }
    if original.order_type != candidate.order_type {
        return Err(GatewayError::PolicyRejected(
            "plugin attempted to alter order_type; blocked fail-closed".to_string(),
        ));
    }
    if original.order_class != candidate.order_class {
        return Err(GatewayError::PolicyRejected(
            "plugin attempted to alter order_class; blocked fail-closed".to_string(),
        ));
    }
    if original.time_in_force != candidate.time_in_force {
        return Err(GatewayError::PolicyRejected(
            "plugin attempted to alter time_in_force; blocked fail-closed".to_string(),
        ));
    }
    if original.asset_class != candidate.asset_class {
        return Err(GatewayError::PolicyRejected(
            "plugin attempted to alter asset_class; blocked fail-closed".to_string(),
        ));
    }
    if original.qty != candidate.qty || original.notional != candidate.notional {
        return Err(GatewayError::PolicyRejected(
            "plugin attempted to alter validated qty/notional; blocked fail-closed".to_string(),
        ));
    }
    if original.limit_price != candidate.limit_price
        || original.stop_price != candidate.stop_price
        || original.trail_percent != candidate.trail_percent
        || original.trail_price != candidate.trail_price
    {
        return Err(GatewayError::PolicyRejected(
            "plugin attempted to alter validated price or trailing stop parameters; blocked fail-closed"
                .to_string(),
        ));
    }
    if original.extended_hours != candidate.extended_hours {
        return Err(GatewayError::PolicyRejected(
            "plugin attempted to alter extended_hours flag; blocked fail-closed".to_string(),
        ));
    }
    if original.client_order_id != candidate.client_order_id {
        return Err(GatewayError::PolicyRejected(
            "plugin attempted to alter client_order_id; blocked fail-closed".to_string(),
        ));
    }
    if original.position_intent != candidate.position_intent {
        return Err(GatewayError::PolicyRejected(
            "plugin attempted to alter position_intent; blocked fail-closed".to_string(),
        ));
    }
    if original.take_profit != candidate.take_profit || original.stop_loss != candidate.stop_loss {
        return Err(GatewayError::PolicyRejected(
            "plugin attempted to alter bracket/OCO take_profit or stop_loss legs; blocked fail-closed"
                .to_string(),
        ));
    }
    Ok(())
}

/// Execute the non-bypassable two-layer validation & enforcement pipeline (works identically on
/// native HTTP servers AND Cloudflare Workers!).
pub async fn execute_two_layer_order_pipeline(
    plugin: &dyn BrokerPlugin,
    request: &OrderRequest,
    policy_ctx: &PolicyContext,
) -> Result<PipelineOutcome, GatewayError> {
    execute_with_reservation(plugin, request, policy_ctx, false, std::future::ready(Ok(()))).await
}

/// Execute an order AFTER explicit operator approval (still re-verifying ALL hard Layer 1 risk
/// limits, kill switch, Layer 2 broker rules, and anti-weakening guard against fresh broker state!).
pub async fn execute_approved_order_pipeline(
    plugin: &dyn BrokerPlugin,
    request: &OrderRequest,
    policy_ctx: &PolicyContext,
) -> Result<PipelineOutcome, GatewayError> {
    execute_with_reservation(plugin, request, policy_ctx, true, std::future::ready(Ok(()))).await
}

/// Reserve the daily budget only after approval and validation, before broker submission.
pub async fn execute_with_reservation(
    plugin: &dyn BrokerPlugin,
    request: &OrderRequest,
    policy_ctx: &PolicyContext,
    operator_approved: bool,
    reserve: impl std::future::Future<Output = Result<(), GatewayError>>,
) -> Result<PipelineOutcome, GatewayError> {
    // LAYER 1: Non-bypassable Common Policy Enforcement
    let decision = evaluate_pre_trade_policy(request, policy_ctx);
    if !decision.allowed {
        return Ok(PipelineOutcome::RejectedByCommonPolicy(decision));
    }

    // LAYER 2a: Additive Broker-Specific Validation (run before queuing approval so invalid
    // broker orders never waste operator time!)
    let broker_validated =
        plugin.validate_broker_order(request, &policy_ctx.account, policy_ctx.asset.as_ref())?;
    enforce_no_policy_weakening(request, &broker_validated)?;

    // Stage B Operator Approval Queue (non-bypassable when enabled by UserTradingPreferences)
    if decision.requires_approval && !operator_approved {
        return Ok(PipelineOutcome::PendingApproval(decision));
    }

    // LAYER 2b: Broker-Specific Wire Customization (e.g. BRK-B -> BRK.B)
    let customized = plugin.customize_wire_order(&broker_validated)?;
    enforce_no_policy_weakening(request, &customized)?;

    // LAYER 3: Broker Execution
    reserve.await?;
    let order = plugin.submit_order(&customized).await?;
    Ok(PipelineOutcome::Submitted {
        decision,
        customized_request: Box::new(customized),
        order: Box::new(order),
    })
}
