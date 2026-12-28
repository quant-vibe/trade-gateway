# QuantVibe Trade Gateway

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

An open-source, standalone, **pure-Rust** trade execution API gateway — the **sole, authoritative trade enforcement & broker-custody boundary**. It combines a **Protobuf (`application/x-protobuf`)** broker plugin architecture, a non-bypassable **two-layer validation & enforcement pipeline**, gateway-enforced **User Trading Preferences**, a **Stage B Operator Approval Queue**, secret-redacted **Trade Alerts**, built-in **Alpaca**, **Robinhood**, and **PaperSim** plugins, permanent `BRK.B` / `BF.B` US share-class normalization, and a **strictly write-only encrypted (`0600`) credential vault**.

---

## Strict 3-Container Secret Boundary

All trades MUST pass through `quantvibe-trade-gateway`. Credentials are strictly partitioned across three isolated containers so a compromise in one layer can never expose another layer's keys:

| Container | Holds Exclusively | Never Holds |
| --- | --- | --- |
| **`quantvibe-trade-gateway`** (this repo, distroless Rust) | **Broker API keys** (`ALPACA_*`, `ROBINHOOD_*`), encrypted `0600` vault key, write-only alert webhook secrets | LLM API keys, ACP OAuth files, `QUANTVIBE_API_KEY` |
| **`quant-agent`** (trading runtime) | Optional **`QUANTVIBE_API_KEY`** + **`TRADE_GATEWAY_AUTH_TOKEN`** + optional **`QUANTVIBE_SWARM_TOKEN`** (submits all orders over authenticated Binary Protobuf `POST /rpc`) | Raw broker API keys, ACP OAuth files |
| **`agent-acp`** (optional isolated ACP CLI sidecar) | **Logged-in ACP CLI OAuth session JSON** (mounted read-only `0600` or secret-staged into tmpfs — **no cloud studio or LLM API key needed**) | Broker API keys, `QUANTVIBE_API_KEY`, `OPENAI_API_KEY` |
| **`agent-codex`** (optional isolated Codex sidecar) | **`OPENAI_API_KEY`** (only needed when using Codex) | Broker API keys, `QUANTVIBE_API_KEY` |

---

## Deployment Topology

### 1. Primary Deployment (Default): User's Own Host via Docker Compose

For full transparency and self-custody, users run `quantvibe-trade-gateway` directly on their own host (`docker-compose.yml`, bound strictly to `127.0.0.1:8788` so `quant-agent`'s Control UI can bind `127.0.0.1:8787`). The user owns their broker keys, sets their own trading preferences and approval thresholds, receives immediate trade alerts, and holds full responsibility for execution.

```bash
cp -n .env.example .env
chmod 600 .env
# Edit .env to set TRADE_GATEWAY_AUTH_TOKEN and QUANT_GATEWAY_VAULT_KEY
docker compose config --images
docker compose pull trade-gateway
docker compose up -d --no-build trade-gateway
curl -fsS http://127.0.0.1:8788/healthz
```

Compose and the Kubernetes manifest pin the same multi-arch gateway by digest.
After configuring the broker, check `curl -fsS http://127.0.0.1:8788/readyz`.
A 503 means the broker is unavailable even if the process is healthy.

**Upgrades** — Keep your original project name, volume and vault key. Update the
Compose file and check for an old `TRADE_GATEWAY_IMAGE` override before pulling.
On the first upgrade to persistent order counts, reconcile today's orders and
active exits first. Earlier orders are absent from the new counter. If needed,
wait for a new New York trading date before resuming entries. Never run
`down -v` during an upgrade.

Keep the vault on persistent storage. Run one writer per broker account. Before
sending an order the gateway creates a zero-byte `pending-submit-*` file for its
plugin and client order ID. A successful or uncertain submission keeps that
ID reserved across restarts. Budget one inode per reserved ID. Use a unique ID
for each new order. A delayed broker lookup can return HTTP 503 while the ID is
reserved. Check broker orders, fills and approvals before taking further action.
Never delete a marker or change the ID to retry an uncertain submission.
An approval that may already have executed cannot be rejected. Once the broker
confirms the order, approve the same ticket to reconcile its recorded order ID.

For a local source build, use a separate tag and an explicit override.

```bash
docker build -t local/trade-gateway:dev .
TRADE_GATEWAY_IMAGE=local/trade-gateway:dev docker compose up -d --pull never trade-gateway
```

Open `http://127.0.0.1:8788/` to save broker keys (strictly write-only — zero reveal), configure trading preferences (including mandatory broker-native GTC brackets on opening equity entries and the default-`block` 30-day IRS wash-sale guard), review Stage B pending approvals, register personal alert webhooks/Bark notifications, and inspect redacted trade alerts.

#### Full Suite on a NAS (Pair with `quant-agent`)

For a turnkey NAS deployment that pairs `quantvibe-trade-gateway` (`:8788`) with `quant-agent` (`:8787`) and an optional isolated AI sidecar, follow the exact copy-pasteable 6-step NAS guide in **[`quant-vibe/agent` — Full Suite Setup on a NAS](https://github.com/quant-vibe/agent#full-suite-setup-on-a-nas-just-works--step-by-step)**:

1. **Generate tokens & bind to your NAS LAN IP:** Set `QUANTVIBE_GATEWAY_BIND_HOST=<NAS_LAN_IP>`, `QUANTVIBE_UI_BIND_HOST=<NAS_LAN_IP>`, and `QUANTVIBE_UI_ALLOWED_HOST=<NAS_LAN_IP>` in `.env` alongside a shared `TRADE_GATEWAY_TOKEN` (`openssl rand -hex 24`), plus `QUANT_GATEWAY_VAULT_KEY` in `.env.gateway` (`chmod 0600`).
2. **Start the full stack:** Run `docker compose -f docker-compose.byoa.yml up -d` from `quantvibe-agent` (both multi-arch `linux/amd64` + `linux/arm64` images pull automatically from Docker Hub).
3. **Open the Gateway UI directly on your LAN at `http://<NAS_LAN_IP>:8788/`:** Enter your `TRADE_GATEWAY_TOKEN` in the **Gateway Auth Token** box, save your Alpaca Paper (`PK...`) or Live (`AK...`) keys, and set **Wash-Sale Guard (30-Day IRS)** (`Block` default or `Warn`).
4. **Verify health visually in both UIs:** Open **`http://<NAS_LAN_IP>:8787/` → System Status** tab to see live checks for Trade Gateway, Alpaca WebSocket fill callbacks, AI engine, and guardrails (with exact fix hints if anything is wrong), and check **My Traders → Status & Health** on `https://quantvibe.app/terminal/auto-trader`.
5. **AI sidecar credentials stay strictly outside the gateway:** If you add a 3rd AI container, `agent-acp` uses your mounted/secret-staged logged-in ACP CLI OAuth JSON (**no cloud studio or LLM API key needed**), while `agent-codex` uses `OPENAI_API_KEY` only.

### 2. Secondary Deployment: Isolated Private / Managed Kubernetes (k3s)

For managed or private cluster hosting (e.g., running your live trading account inside a dedicated Kubernetes namespace such as `quantvibe-trader`):
- Deploy [`deploy/k3s/deployment.yaml`](deploy/k3s/deployment.yaml) using the zero-shell non-root **distroless** Rust image (`gcr.io/distroless/cc-debian12:nonroot`, `USER 1000:1000`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`).
- Mount live Alpaca credentials (`ALPACA_LIVE_API_KEY`, `ALPACA_LIVE_SECRET_KEY`), `QUANT_GATEWAY_VAULT_KEY`, and `TRADE_GATEWAY_AUTH_TOKEN` via Kubernetes Secret / Vault Agent **exclusively inside the `quantvibe-trade-gateway` pod** (never in `quant-agent`!).
- `Service` is strictly `ClusterIP` (never exposed via public Ingress); `NetworkPolicy` restricts ingress strictly to `quant-agent` pods and egress to DNS + pinned broker HTTPS (`443`).
- Built-in Kubernetes probes & lifecycle:
  - `GET /healthz` — liveness probe
  - `GET /readyz` — readiness probe (`200 OK` when active broker plugin is healthy, `503 Service Unavailable` otherwise)
  - Graceful `SIGTERM` + `SIGINT` connection draining

### 3. Optional / Experimental: Cloudflare Workers & Queues (`deploy/cloudflare-worker/`)

`gateway-core`, `gateway-plugin-sdk`, `plugin-alpaca`, and `plugin-robinhood` compile cleanly to **`wasm32-unknown-unknown`** (`--no-default-features`) and include an optional Cloudflare Worker + Queues Protobuf edge adapter in `deploy/cloudflare-worker/` (useful for stateless paper/dry-run edge adapters or async `FillAuditEvent` Queue fan-out).

> **Custody Notice:** Cloudflare Workers is strictly **optional/experimental** and **NOT recommended for live real-money broker credential custody**. Host live accounts on the user's own machine (Docker Compose) or an isolated private k3s cluster (`deploy/k3s/deployment.yaml`).

---

## Key Capabilities

- **Non-Bypassable Two-Layer Validation & Enforcement Pipeline:**
  - **Layer 1 — Common Layer (`gateway-core`):** Always executes BEFORE any broker plugin hook is called:
    - Persistent **User Trading Preferences** (`GET`/`PUT /v1/preferences`): allowed/blocked symbols (canonically matching `BRK.B` <-> `BRK-B`, `BF.B` <-> `BF-B`), `allow_equities`, `allow_options`, `allow_short_equity`, `allow_extended_hours`, `allow_fractional_shares`, `max_order_notional`, `max_single_position_pct`, `max_daily_loss`, `max_drawdown_pct`, `max_orders_per_day`, `wash_sale_policy` (`"block"` default / `"warn"` in UI), and Stage B `require_approval` / `approval_threshold_usd`.
    - **Wash-Trade & 30-Day IRS Wash-Sale Guards:** Always-ON opposite-side wash-trade crossing guard (`WASH_TRADE_OPPOSITE_ORDER_CONFLICT`) plus a configurable IRS Section 1091 30-day wash-sale cooldown (`wash_sale_policy: "block"` default, configurable `Block` / `Warn` via UI `<select>`, covering exact symbol + underlying ↔ CALL equivalence and reconstructing realized losses from broker fill history if local state is lost).
    - Fixed-point `10^-9` positive qty/price/notional and cross-leg Bracket / OCO / OTO price geometry checks.
    - Dual live-execution lock (`QUANT_ALLOW_LIVE_EXECUTION=1` AND `QUANT_CONFIRM_LIVE_EXECUTION=true`), kill switch, idempotent `client_order_id`, short-option collateral exposure, covered-call share encumbrance, and closing over-sell / short-flip prevention.
  - **Layer 2 — Broker Plugin Layer (`BrokerPlugin`):** Additive broker-specific validation & wire customization (`format_symbol`, `validate_broker_order`, `customize_wire_order`) plus an **anti-weakening guard** proving no plugin can ever mutate validated risk parameters.
- **Stage B Operator Approval Queue:**
  - Opening orders matching `require_approval` or `notional >= approval_threshold_usd` are held in the gateway (`202 Accepted`) without touching the broker until explicitly approved (`POST /v1/approvals/{id}/approve`, which re-verifies ALL hard Layer 1 + Layer 2 rules against live broker state!) or rejected (`POST /v1/approvals/{id}/reject`).
- **Gateway-Owned Write-Ahead Exit Arming & Signed Order-Fill Callbacks:**
  - Watches broker fills across ALL plugins via real-time **Alpaca WebSocket `trade_updates`** streaming plus a bounded fallback poller (`QUANT_GATEWAY_FILL_POLL_INTERVAL_SECS=10`) covering Robinhood, PaperSim, and external Protobuf plugins.
  - For simple opening orders carrying AI exit targets (options, non-bracket brokers, or extended-hours entries), persists `GatewayPendingExitPlan` write-ahead (`pending_exit_plans.json`, `0600` atomic) *before* broker submission, strips broker-unsupported bracket fields on the wire, and immediately arms/upsizes resting `SELL` / `SELL_TO_CLOSE` exit orders directly at the broker upon fill or partial fill (clamped `<= live position_qty`, idempotent across timeouts/restarts, with bounded retry on 429/503 and next-open re-arming for expired multi-day option `DAY` limits).
  - Quarantines corrupted operational state files (`*.corrupt.<timestamp>`) cleanly with a high-severity alert without crash-looping or blindly liquidating holdings.
  - Deduplicates fills durably (`seen_fill_ids.json`, `0600` atomic) with safe startup priming and dispatches HMAC-SHA256 signed `OrderFillCallbackEvent` webhooks (including `armed_exit_order_ids`, `X-Gateway-Timestamp`, and `X-Gateway-Signature: sha256=<hex>`) with bounded exponential-backoff retry and SSRF/IMDS/redirect protection (`Policy::none()`).
  - Supports static config (`QUANT_GATEWAY_FILL_CALLBACK_URL`) and authenticated runtime registration (`POST /v1/callbacks/register`).
- **Gateway-Enforced Trade Alerts & Personal Push / Webhook / NotifyHub Dispatch:**
  - Automatically records secret-redacted alerts (`GET /v1/alerts`) on `order_submitted`, `order_filled`, `order_rejected_by_policy`, `order_pending_approval`, `kill_switch_tripped`, `daily_loss_limit_hit`, and `broker_unavailable`.
  - Register SSRF-validated HTTPS JSON webhooks or **NotifyHub Binary Protobuf** destinations via write-only `POST /v1/alerts/destinations` (`GET /v1/alerts/destinations/status` exposes metadata only — zero webhook URL/token reveal!).
  - Optional personal **Bark** push alerts via `QUANT_BARK_URL=https://api.day.app/<device_key>` (or an internal cluster Bark server explicitly allowlisted via `QUANT_BARK_ALLOWED_INTERNAL_HOSTS`) and optional **NotifyHub** via explicit `QUANT_NOTIFY_HUB_BASE_URL` + `QUANT_NOTIFY_HUB_API_KEY`. Test end-to-end delivery with `POST /v1/alerts/test`.
- **Zero-Leak Write-Only Credential Vault (`0600` Encrypted):**
  - Pure-Rust Encrypt-then-MAC (`AES-128-CBC` + PKCS#7 + `HMAC-SHA256`, domain-separated KDF, CSPRNG IVs, atomic `0600` writes, symlink refusal, key rotation).
  - **Zero reveal — even to the account owner:** `GET /v1/credentials` returns `405 Method Not Allowed`, `GET /v1/credentials/status` returns metadata only (`write_only: true, revealable: false`), and an active DLP scrubber strips saved secrets from every error response even if an upstream broker echoes them back.
- **Protobuf-First Plugin Protocol ([`quant-vibe/api` `trade_gateway.proto`](https://github.com/quant-vibe/api/blob/main/proto/quantvibe/trade_gateway/v1/trade_gateway.proto)):**
  - Binary Protobuf (`Content-Type: application/x-protobuf`) on `POST /rpc` and content-negotiated `/v1/*` routes, plus 4-byte length-delimited binary Protobuf framing for out-of-process stdio plugins (`StdioProtobufPlugin`).
  - Built-in plugins: `plugin-alpaca`, `plugin-robinhood`, `plugin-papersim`.
- **Consolidated Execution Core:**
  - Includes Software-OCO exit monitoring (`gateway_core::oco`), US XNYS market calendar & canonical broker reconciliation (`gateway_core::reconcile`), and Alpaca/Robinhood wire adapters with permanent `BRK.B` / `BF.B` normalization.

---

## HTTP & Protobuf API Reference

| Method & Path | Protocol | Description |
| --- | --- | --- |
| `POST /rpc` | `application/x-protobuf` | Primary authenticated Binary Protobuf RPC (`PluginRpcRequest` -> `PluginRpcResponse`, full two-layer policy on `SubmitOrder`) |
| `GET /` | HTML (strict CSP) | Local control UI (write-only keys, preferences, Stage B approvals, alerts — zero reveal) |
| `GET /healthz` | JSON | Fast k3s liveness probe |
| `GET /readyz` | JSON | Strict k3s readiness probe (`200` healthy / `503` degraded) |
| `GET /v1/plugins` | Protobuf / JSON | List registered built-in and external Protobuf plugins |
| `GET /v1/account` | Protobuf / JSON | Canonical account balances & health flags (`?plugin=<id>`) |
| `GET /v1/positions` | Protobuf / JSON | Open positions (`symbol: BRK-B`, `broker_symbol: BRK.B`) |
| `GET /v1/orders` | Protobuf / JSON | Orders list (`?plugin=&status=&limit=&symbols=`) |
| `GET /v1/orders/by-client-id/{cid}` | Protobuf / JSON | Idempotent order lookup by `client_order_id` |
| `GET /v1/fills` | Protobuf / JSON | Execution fills (`?plugin=&symbol=&limit=`) |
| `GET /v1/assets/{symbol}` | Protobuf / JSON | Asset lookup (accepts both `BRK-B` and `BRK.B`) |
| `POST /v1/orders` | Protobuf / JSON | Two-layer policy-gated idempotent order submission (`201` submitted / `202` pending approval / `422` rejected) |
| `PATCH /v1/orders/{id}` | Protobuf / JSON | Replace/modify an open order (`limit_price`, `stop_price`, `stop_limit_price`, `qty`, including nested bracket/OCO exit legs) |
| `DELETE /v1/orders/{id}` | Protobuf / JSON | Cancel an open order |
| `POST /v1/callbacks/register` | JSON (authenticated) | Register an SSRF-validated programmatic order-fill callback URL (HMAC-SHA256 signed with `TRADE_GATEWAY_AUTH_TOKEN`) |
| `GET /v1/callbacks/status` | JSON | Metadata-only fill callback registration & delivery status |
| `GET /v1/exit-plans` | JSON | Read-only status of gateway-owned write-ahead exit arming plans |
| `GET /v1/wash-sales` | JSON | Active 30-day IRS wash-sale cooldowns & effective `wash_sale_policy` |
| `POST /v1/kill-switch` | Protobuf / JSON | Arm or disarm emergency trading halt (emits `kill_switch_tripped` alert) |
| `GET` / `PUT /v1/preferences` | Protobuf / JSON | View & update persistent User Trading Preferences |
| `GET /v1/approvals` | Protobuf / JSON | List Stage B pending/resolved operator approval queue |
| `POST /v1/approvals/{id}/approve` | Protobuf / JSON | Approve & submit a Stage B pending order (re-runs full policy) |
| `POST /v1/approvals/{id}/reject` | Protobuf / JSON | Reject a Stage B pending order |
| `GET /v1/alerts` | Protobuf / JSON | List secret-redacted Trade & Guardrail Alerts |
| `POST /v1/alerts/destinations` | JSON (write-only) | Save encrypted webhook / NotifyHub Protobuf destination (zero reveal) |
| `GET /v1/alerts/destinations/status` | JSON (metadata-only) | List alert destination metadata (`write_only: true, revealable: false`) |
| `POST /v1/credentials` | JSON (write-only) | Save encrypted `0600` broker credentials (zero reveal) |
| `GET /v1/credentials/status` | Protobuf / JSON | Metadata-only profile status (`write_only: true, revealable: false`) |

---

## How to Build & Plug In Your Own Broker

1. **Out-of-process Protobuf Plugin (Any Language, Zero Forking):** Generate bindings from the canonical schema in [`quant-vibe/api`](https://github.com/quant-vibe/api/blob/main/proto/quantvibe/trade_gateway/v1/trade_gateway.proto) and expose either length-delimited stdio Protobuf (`transport: "stdio_protobuf"`) or HTTP `POST /rpc` `application/x-protobuf` (`transport: "http_protobuf"`). Reference your `plugin.json` manifest (see [`examples/robinhood-plugin-manifest/plugin.json`](examples/robinhood-plugin-manifest/plugin.json)) in `config.toml`.
2. **In-process Rust Plugin (Like `crates/plugin-robinhood`):** Implement `gateway_plugin_sdk::BrokerPlugin` including `format_symbol`, `validate_broker_order`, and `customize_wire_order`.

---

## Quote freshness

For equities, the Alpaca plugin retries missing snapshots and observations
older than five minutes against the latest quotes endpoint on the same feed.
A newer valid observation replaces the whole quote. If the provider has no
new data, a reference price can still carry an earlier session timestamp.
Always check the event time and spread before placing an order. A successful
response alone does not establish that a price is executable.

## Verification & Testing

Run `scripts/check-order-recovery.sh` with the locked dependencies cached. The
offline benchmark requires all 13 named checks. It covers restart and retry
safety, cumulative fills, exit ownership, account and market availability,
and quote timestamps. It measures software behavior only. Keep the full
workspace tests and any investment performance studies separate.

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check --target wasm32-unknown-unknown -p cloudflare-worker-gateway
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE). All runtime dependencies use permissive commercial-friendly open-source licenses (`MIT`, `Apache-2.0`, `BSD-*`, `ISC`, `Zlib`, `Unicode-3.0`).
