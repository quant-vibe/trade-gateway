#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
render() {
  env -i PATH="$PATH" HOME="$HOME" "$@" docker compose -p check -f docker-compose.yml --env-file /dev/null config --format json
}
if render >/dev/null 2>&1; then
  echo "Accepted missing gateway token" >&2
  exit 1
fi
token=TRADE_GATEWAY_AUTH_TOKEN=configuration-check-only
image=$(awk '$1=="image:" {print $2}' deploy/k3s/deployment.yaml)
[[ $image =~ ^docker\.io/quantvibe/quantvibe-trade-gateway:sha-[0-9a-f]{7,40}@sha256:[a-f0-9]{64}$ ]]
render "$token" | jq -e --arg image "$image" '
  .services["trade-gateway"] |
  .image == $image and .build == null and .ports[0].host_ip == "127.0.0.1" and
  .environment.QUANT_GATEWAY_ENVIRONMENT == "paper" and
  .environment.QUANT_ALLOW_LIVE_EXECUTION == "0" and
  .environment.QUANT_CONFIRM_LIVE_EXECUTION == "false" and
  .volumes[0].source == "gateway_vault" and .volumes[0].target == .environment.QUANT_GATEWAY_VAULT_DIR'
render "$token" TRADE_GATEWAY_IMAGE=local/trade-gateway:dev |
  jq -e '.services["trade-gateway"].image == "local/trade-gateway:dev"'
