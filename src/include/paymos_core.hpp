#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace paymos {

inline constexpr int64_t kDefaultWebhookToleranceSeconds = 300;
inline constexpr size_t kSha256DigestSize = 32;
inline constexpr size_t kSha256BlockSize = 64;

//! Pure C++17 RFC 6234 SHA-256 streaming hasher (zero external dependencies).
class Sha256 {
public:
	Sha256();
	void Update(const uint8_t *data, size_t length);
	void Update(std::string_view data);
	std::array<uint8_t, kSha256DigestSize> Finalize();

private:
	void Compress(const uint8_t block[kSha256BlockSize]);

	uint32_t state_[8];
	uint8_t block_[kSha256BlockSize];
	size_t block_len_;
	uint64_t total_bytes_;
};

//! Pure C++17 RFC 2104 HMAC-SHA256 streaming authenticator.
class HmacSha256 {
public:
	explicit HmacSha256(std::string_view key);
	~HmacSha256();

	HmacSha256(const HmacSha256 &) = delete;
	HmacSha256 &operator=(const HmacSha256 &) = delete;

	void Update(const uint8_t *data, size_t length);
	void Update(std::string_view data);
	std::array<uint8_t, kSha256DigestSize> Finalize();

private:
	Sha256 inner_;
	std::array<uint8_t, kSha256BlockSize> opad_;
};

//! Compute raw 32-byte SHA-256 digest.
std::array<uint8_t, kSha256DigestSize> Sha256Bytes(std::string_view data);

//! Compute lowercase 64-character hex SHA-256 digest.
std::string Sha256HexLower(std::string_view data);

//! Compute raw 32-byte HMAC-SHA256 digest.
std::array<uint8_t, kSha256DigestSize> HmacSha256Bytes(std::string_view key, std::string_view message);

//! Compute lowercase 64-character hex HMAC-SHA256 digest.
std::string HmacSha256HexLower(std::string_view key, std::string_view message);

//! RFC 4648 standard Base64 encoder with '=' padding.
std::string Base64Encode(const uint8_t *data, size_t length);

//! Constant-time byte comparison for buffers of identical length.
bool ConstantTimeEquals(const uint8_t *a, const uint8_t *b, size_t length);

//! Constant-time string comparison (returns false when lengths differ).
bool ConstantTimeEquals(std::string_view a, std::string_view b);

//! Verify Paymos X-Webhook-Signature header (`t={unix},v1={64-lower-hex}[,v1=...]`).
//! Fail-closed: returns false on any malformed input, empty secret, negative tolerance,
//! timestamp overflow/skew beyond tolerance, or HMAC mismatch.
bool VerifyWebhook(std::string_view payload, std::string_view signature_header, std::string_view secret,
                   int64_t now_timestamp, int64_t tolerance_seconds = kDefaultWebhookToleranceSeconds);

//! Compute canonical Paymos Authorization header (`HMAC-SHA256 {api_key}:{base64_hmac_sha256}`).
//! Returns false and populates out_error on validation failure.
bool SignRequest(std::string_view method, std::string_view path, std::string_view query, std::string_view body,
                 int64_t timestamp, std::string_view api_key, std::string_view api_secret,
                 std::string &out_authorization, std::string &out_error);

//! Build canonical Paymos Hosted Checkout URL (`https://checkout.paymos.io/invoice/{invoice_id}`).
//! Returns false and populates out_error if invoice_id fails strict `^[A-Za-z0-9_-]{1,128}$`.
bool CheckoutUrl(std::string_view invoice_id, std::string &out_url, std::string &out_error);

//! Check whether asset is one of the 5 Paymos assets: 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT.
bool IsSupportedAsset(std::string_view asset);

//! Return invoice decimal precision for supported Paymos assets (2 for stablecoins, 6 for XAUT; nullopt otherwise).
std::optional<int32_t> AssetDecimals(std::string_view asset);

//! Check whether network is one of the 13 supported Paymos mainnet deposit networks.
bool IsSupportedNetwork(std::string_view network);

//! Check whether network is one of the 11 supported Paymos mainnet withdrawal networks (excludes deposit-only NEAR, SUI).
bool IsWithdrawalNetwork(std::string_view network);

//! Return ISO 4217 minor-unit decimal precision for the 45 supported Paymos fiat currencies (nullopt otherwise).
std::optional<int32_t> FiatDecimals(std::string_view currency);

} // namespace paymos
