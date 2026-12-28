#!/usr/bin/env bash
# Offline engineering benchmark. Missing, skipped, duplicate or failing cases fail this run.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
export LC_ALL=C
scratch="${XDG_CACHE_HOME:-$HOME/.cache}/quant/tmp"
mkdir -p "$scratch"
work=$(mktemp -d "$scratch/gateway-recovery.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export TMPDIR="$work"
cases=(
  submission::tests::pending_ids_are_exclusive_by_plugin_and_only_the_owner_can_release
  wire::tests::terminal_cancellations_preserve_explicit_partial_fills_and_reject_ambiguous_legs
  alpaca_get_order_fetches_child_leg_directly_over_json_and_protobuf
  fill_recovery_preserves_cumulative_quantity_and_entry_ownership
  alpaca_clock_merge_and_overnight_asset_gate_e2e
  get_latest_quotes_alpaca_binary_protobuf_and_json_e2e
  get_latest_quotes_prefers_alpaca_snapshot_trade_price_and_guards_stale_book_e2e
  alpaca_clock_and_overnight_asset_lookup_failures_fail_closed_e2e
  cuj_concurrent_idempotency_and_whitespace_normalization
  daily_budget_survives_gateway_restart
  write_ahead_plan_merge_preserves_concurrent_ws_armed_state_and_cancel_replace_serialize
  verifier_r1_exit_arming_partial_cancel_replaced_fill_fresh_qty_and_fail_closed_regressions
  scenario_4_partial_fills_upsize_single_exit_clamped_to_live_position
)
printf '%s ok\n' "${cases[@]}" | sort > "$work/expected"
cargo test --workspace --locked --offline --no-fail-fast -- \
  --test-threads=1 --exact "${cases[@]}" | tee "$work/run"
awk '$1 == "test" && $3 == "..." {print $2, $4}' "$work/run" | sort > "$work/actual"
diff -u "$work/expected" "$work/actual"
echo "Order recovery and quote checks passed: ${#cases[@]}/${#cases[@]}"
