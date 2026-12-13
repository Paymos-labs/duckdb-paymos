# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `duckdb-paymos`, please disclose it responsibly by emailing **security@paymos.io**.

Please include:

- A clear description of the issue and potential impact.
- Minimal SQL queries or C++ inputs to reproduce the issue.
- The DuckDB version, platform, and extension commit/version used.

Do **not** open a public GitHub issue for undisclosed security vulnerabilities.

## Security Guarantees in This Extension

- **Zero external dependencies:** Pure C++17 implementations of RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, and constant-time comparison minimize supply-chain exposure across Linux, macOS, Windows, and WebAssembly targets.
- **Fail-closed webhook verification:** `paymos_verify_webhook` enforces strict `X-Webhook-Signature` parsing (`t={unix},v1={64-lower-hex}[,v1=...]`), constant-time digest comparison across all rotation candidates, and overflow-safe replay window checks.
- **Secret handling:** Never commit live Paymos signing secrets (`sk_live_*`, `sk_test_*`) or webhook secrets (`whsec_*`) — or production API key pairs (`pk_live_*`, `rk_live_*`) — in SQL files or query logs. Both Payment (`pk_*`) and Payout (`rk_*`) signing secrets use `sk_live_*` / `sk_test_*`. Pass secrets via DuckDB bound parameters or ephemeral variables, and avoid persisting signed headers or raw secrets in tables.
- **Strict input validation:** `paymos_sign_request` and `paymos_checkout_url` reject control characters, newline injection, delimiter injection, and path traversal with `InvalidInputException`.
