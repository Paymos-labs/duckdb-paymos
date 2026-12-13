# duckdb-paymos

Zero-dependency C++17 [DuckDB](https://duckdb.org) Community Extension (`paymos`, targeting DuckDB `v2.0.1`) for [Paymos](https://paymos.io) crypto payment analytics, webhook auditing, HMAC-SHA256 request signing, and currency/network validation in SQL.

- **Pure C++17, zero external dependencies:** Self-contained RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, and constant-time comparison — no OpenSSL and zero external vcpkg packages. Builds cleanly on Linux, macOS, Windows, and WebAssembly (`wasm_mvp`, `wasm_eh`, `wasm_threads`).
- **Fail-closed cryptography:** Constant-time multi-signature (`v1=`) rotation checks, strict `X-Webhook-Signature` parsing, overflow-safe replay tolerance windows, and strict control-character / path-traversal rejection.
- **Canonical Paymos catalog:** Supports Paymos's custodial payment model across 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimal places) and gold-backed `XAUT` (6 invoice decimal places), 13 mainnet deposit networks, 11 withdrawal networks (`NEAR` and `SUI` are deposit-only), and all 45 ISO 4217 fiat currencies.

## Installation

Once published to the DuckDB Community Extensions repository:

```sql
INSTALL paymos FROM community;
LOAD paymos;
```

## SQL Functions

| Function | Return Type | Description |
| --- | --- | --- |
| `paymos_verify_webhook(payload, signature_header, secret, now_timestamp [, tolerance_seconds])` | `BOOLEAN` | Verify a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`) using constant-time HMAC-SHA256. Defaults `tolerance_seconds` to `300`. |
| `paymos_sign_request(method, path, query, body, timestamp, api_key, api_secret)` | `VARCHAR` | Compute canonical `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` header value for `https://api.paymos.io`. Non-empty `query` must start with `?` (never bare `?`). Pair with `X-Request-Timestamp: {timestamp}`. |
| `paymos_checkout_url(invoice_id)` | `VARCHAR` | Validate `invoice_id` (`^[A-Za-z0-9_-]{1,128}$`) and return `https://checkout.paymos.io/invoice/{invoice_id}`. |
| `paymos_is_supported_asset(asset)` | `BOOLEAN` | Return `true` for the 5 supported Paymos assets: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`. |
| `paymos_asset_decimals(asset)` | `INTEGER` | Return `2` for stablecoins (`USDT`, `USDC`, `USD1`, `DAI`), `6` for gold-backed `XAUT`, or `NULL` for unsupported assets. |
| `paymos_is_supported_network(network)` | `BOOLEAN` | Return `true` for the 13 supported mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`). |
| `paymos_is_withdrawal_network(network)` | `BOOLEAN` | Return `true` for the 11 supported mainnet withdrawal networks (`NEAR` and `SUI` return `false`). |
| `paymos_fiat_decimals(currency)` | `INTEGER` | Return ISO 4217 minor-unit decimal precision for the 45 supported fiat currencies (`0` for `JPY`, `KRW`, `VND`, `CLP`; `3` for `BHD`, `KWD`; `2` for the remaining 39; `NULL` otherwise). |

All functions propagate SQL `NULL` inputs cleanly. `paymos_sign_request` and `paymos_checkout_url` are registered as fallible functions in DuckDB v2.0.1, so invalid inputs throw `InvalidInputException` (and work seamlessly with `TRY(...)`).

## Usage Examples

### 1. Audit Archived Webhook Deliveries in Parquet / JSONL

```sql
LOAD paymos;

-- Pass the webhook secret via a bound parameter ($secret) in client drivers,
-- or via getenv('PAYMOS_WEBHOOK_SECRET') when using the DuckDB CLI.
SELECT
    event_id,
    received_at,
    paymos_verify_webhook(
        raw_body,
        x_webhook_signature,
        $secret,
        epoch(received_at)::BIGINT,
        300
    ) AS signature_valid
FROM read_parquet('webhook_deliveries/*.parquet')
WHERE NOT signature_valid;
```

`paymos_verify_webhook` follows the exact [Paymos webhook verification specification](https://paymos.io/docs/webhooks/verify):
- Signed string is `{t}.{raw_utf8_body}` using HMAC-SHA256.
- Supports multiple comma-separated `v1=` signatures for zero-downtime secret rotation.
- Fail-closed (`false`) on empty secrets, negative tolerance, duplicate `t=`, leading-zero or non-ASCII-digit timestamps, uppercase hex or wrong-length `v1=`, unknown keys, whitespace in signature components, or `|now - t| > tolerance_seconds`.

### 2. Sign Requests for `https://api.paymos.io`

Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) share the single API host `https://api.paymos.io` (see [Paymos Testing & Sandbox](https://paymos.io/docs/testing)). Always send the returned value as the `Authorization` header alongside `X-Request-Timestamp: {timestamp}`:

```sql
SELECT
    1700000000 AS x_request_timestamp,
    paymos_sign_request(
        'POST',
        '/v1/invoices',
        '',
        '{"amount":"10.00"}',
        1700000000,
        'pk_test_key',
        'sk_test_secret'
    ) AS authorization_header;
-- HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=
```

When `body` is empty (`''`), `body_hash` in the canonical signing string `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}` is the empty string `''` (never SHA-256 of empty bytes). When `query` is non-empty, it must start with `'?'` and include at least one parameter (for example `'?limit=50'`); raw `'limit=50'` and bare `'?'` are rejected with `InvalidInputException`.

### 3. Validate Checkout URLs, Assets, Networks, and Fiat Precision

```sql
SELECT
    invoice_id,
    paymos_checkout_url(invoice_id) AS checkout_url,
    paymos_asset_decimals(asset) AS asset_dp,
    paymos_is_supported_network(network) AS deposit_ok,
    paymos_is_withdrawal_network(network) AS payout_ok,
    paymos_fiat_decimals(fiat_currency) AS fiat_dp
FROM merchant_invoices;
```

## Supported Currencies & Networks

- **5 Supported Assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI` — 2 decimals) and 1 gold-backed asset (`XAUT` — 6 decimals).
- **13 Deposit Networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`.
- **11 Withdrawal Networks:** Same set excluding deposit-only `NEAR` and `SUI`.
- **45 ISO 4217 Fiat Currencies:**
  - **0 decimals (4):** `JPY`, `KRW`, `VND`, `CLP`
  - **3 decimals (2):** `BHD`, `KWD`
  - **2 decimals (39):** `AED`, `ARS`, `AUD`, `BDT`, `BMD`, `BRL`, `CAD`, `CHF`, `CNY`, `CZK`, `DKK`, `EUR`, `GBP`, `GEL`, `HKD`, `HUF`, `IDR`, `ILS`, `INR`, `LKR`, `MMK`, `MXN`, `MYR`, `NGN`, `NOK`, `NZD`, `PHP`, `PKR`, `PLN`, `RUB`, `SAR`, `SEK`, `SGD`, `THB`, `TRY`, `TWD`, `UAH`, `USD`, `ZAR`

## Building & Testing

### Standalone C++17 Core Conformance Tests (Zero Dependencies)

Compiles and runs all 20/20 Paymos SDK conformance vectors plus adversarial and catalog tests without requiring a DuckDB build tree:

```bash
g++ -std=c++17 -O2 -Wall -Wextra -Werror -Wpedantic -Wconversion \
  -fsanitize=address,undefined \
  -I src/include \
  src/paymos_core.cpp tests/test_paymos_core.cpp \
  -o test_paymos_core
./test_paymos_core
```

### Full DuckDB Extension Build & SQLLogicTest

Clone pinned DuckDB `v2.0.1` and `extension-ci-tools` (`v2.0-cyanoptera`) into the repository root, then build and run the SQLLogicTest suite:

```bash
git clone --branch v2.0.1 --depth 1 https://github.com/duckdb/duckdb.git duckdb
git clone --branch v2.0-cyanoptera --depth 1 https://github.com/duckdb/extension-ci-tools.git extension-ci-tools
make release
make test_release
```

## Documentation & Links

- [Paymos](https://paymos.io)
- [API Overview](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks Overview](https://paymos.io/docs/webhooks)
- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Testing & Sandbox](https://paymos.io/docs/testing)

## Security & License

- Security disclosures: see [SECURITY.md](SECURITY.md) (`security@paymos.io`).
- License: [MIT](LICENSE) — Copyright (c) 2026 Paymos Labs.
