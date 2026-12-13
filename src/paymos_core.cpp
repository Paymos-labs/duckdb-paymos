#include "paymos_core.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <vector>

namespace paymos {

namespace {

constexpr uint32_t kSha256K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

inline uint32_t RotR(uint32_t value, uint32_t bits) {
	return (value >> bits) | (value << (32U - bits));
}

void SecureZero(void *ptr, size_t len) {
	volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
	for (size_t i = 0; i < len; ++i) {
		p[i] = 0;
	}
}

std::string BytesToHexLower(const uint8_t *data, size_t length) {
	static constexpr char kHexDigits[] = "0123456789abcdef";
	std::string out;
	out.resize(length * 2U);
	for (size_t i = 0; i < length; ++i) {
		out[i * 2U] = kHexDigits[(data[i] >> 4U) & 0x0FU];
		out[i * 2U + 1U] = kHexDigits[data[i] & 0x0FU];
	}
	return out;
}

bool DecodeLowerHex32(std::string_view hex, std::array<uint8_t, kSha256DigestSize> &out) {
	if (hex.size() != kSha256DigestSize * 2U) {
		return false;
	}
	for (size_t i = 0; i < kSha256DigestSize; ++i) {
		const char hi = hex[i * 2U];
		const char lo = hex[i * 2U + 1U];
		uint8_t hi_val = 0;
		uint8_t lo_val = 0;
		if (hi >= '0' && hi <= '9') {
			hi_val = static_cast<uint8_t>(hi - '0');
		} else if (hi >= 'a' && hi <= 'f') {
			hi_val = static_cast<uint8_t>(10 + (hi - 'a'));
		} else {
			return false;
		}
		if (lo >= '0' && lo <= '9') {
			lo_val = static_cast<uint8_t>(lo - '0');
		} else if (lo >= 'a' && lo <= 'f') {
			lo_val = static_cast<uint8_t>(10 + (lo - 'a'));
		} else {
			return false;
		}
		out[i] = static_cast<uint8_t>((hi_val << 4U) | lo_val);
	}
	return true;
}

bool ParseNonNegativeInt64Strict(std::string_view text, int64_t &out_value) {
	if (text.empty()) {
		return false;
	}
	if (text.size() > 1U && text[0] == '0') {
		return false;
	}
	constexpr int64_t kMaxI64 = std::numeric_limits<int64_t>::max();
	int64_t acc = 0;
	for (char c : text) {
		if (c < '0' || c > '9') {
			return false;
		}
		const int64_t digit = static_cast<int64_t>(c - '0');
		if (acc > (kMaxI64 - digit) / 10) {
			return false;
		}
		acc = acc * 10 + digit;
	}
	out_value = acc;
	return true;
}

//! Normalize strict ASCII alphanumeric token to uppercase without trimming whitespace.
//! Returns false if empty, exceeds max_len, or contains any non-alphanumeric ASCII / non-ASCII byte.
bool NormalizeAsciiAlnumUpper(std::string_view input, char *buf, size_t max_len, size_t &out_len) {
	if (input.empty() || input.size() > max_len) {
		return false;
	}
	for (size_t i = 0; i < input.size(); ++i) {
		const unsigned char c = static_cast<unsigned char>(input[i]);
		if (c >= 'a' && c <= 'z') {
			buf[i] = static_cast<char>(c - ('a' - 'A'));
		} else if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			buf[i] = static_cast<char>(c);
		} else {
			return false;
		}
	}
	out_len = input.size();
	return true;
}

bool HasControlOrSpaceAscii(std::string_view s) {
	for (char ch : s) {
		const unsigned char c = static_cast<unsigned char>(ch);
		if (c <= 0x20U || c == 0x7FU) {
			return true;
		}
	}
	return false;
}

constexpr size_t kMaxWebhookSegments = 256;
constexpr size_t kMaxMethodLength = 32;
constexpr size_t kMaxInvoiceIdLength = 128;

} // namespace

Sha256::Sha256()
    : state_{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
             0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U},
      block_{}, block_len_(0), total_bytes_(0) {
}

void Sha256::Compress(const uint8_t block[kSha256BlockSize]) {
	uint32_t w[64];
	for (size_t i = 0; i < 16; ++i) {
		w[i] = (static_cast<uint32_t>(block[i * 4U]) << 24U) | (static_cast<uint32_t>(block[i * 4U + 1U]) << 16U) |
		       (static_cast<uint32_t>(block[i * 4U + 2U]) << 8U) | static_cast<uint32_t>(block[i * 4U + 3U]);
	}
	for (size_t i = 16; i < 64; ++i) {
		const uint32_t s0 = RotR(w[i - 15], 7U) ^ RotR(w[i - 15], 18U) ^ (w[i - 15] >> 3U);
		const uint32_t s1 = RotR(w[i - 2], 17U) ^ RotR(w[i - 2], 19U) ^ (w[i - 2] >> 10U);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	uint32_t a = state_[0];
	uint32_t b = state_[1];
	uint32_t c = state_[2];
	uint32_t d = state_[3];
	uint32_t e = state_[4];
	uint32_t f = state_[5];
	uint32_t g = state_[6];
	uint32_t h = state_[7];

	for (size_t i = 0; i < 64; ++i) {
		const uint32_t s1 = RotR(e, 6U) ^ RotR(e, 11U) ^ RotR(e, 25U);
		const uint32_t ch = (e & f) ^ ((~e) & g);
		const uint32_t temp1 = h + s1 + ch + kSha256K[i] + w[i];
		const uint32_t s0 = RotR(a, 2U) ^ RotR(a, 13U) ^ RotR(a, 22U);
		const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		const uint32_t temp2 = s0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + temp1;
		d = c;
		c = b;
		b = a;
		a = temp1 + temp2;
	}

	state_[0] += a;
	state_[1] += b;
	state_[2] += c;
	state_[3] += d;
	state_[4] += e;
	state_[5] += f;
	state_[6] += g;
	state_[7] += h;

	SecureZero(w, sizeof(w));
}

void Sha256::Update(const uint8_t *data, size_t length) {
	if (length == 0 || data == nullptr) {
		return;
	}
	total_bytes_ += static_cast<uint64_t>(length);
	size_t offset = 0;

	if (block_len_ > 0) {
		const size_t space = kSha256BlockSize - block_len_;
		const size_t to_copy = std::min(space, length);
		std::memcpy(block_ + block_len_, data, to_copy);
		block_len_ += to_copy;
		offset += to_copy;
		if (block_len_ == kSha256BlockSize) {
			Compress(block_);
			block_len_ = 0;
		}
	}

	while (offset + kSha256BlockSize <= length) {
		Compress(data + offset);
		offset += kSha256BlockSize;
	}

	if (offset < length) {
		block_len_ = length - offset;
		std::memcpy(block_, data + offset, block_len_);
	}
}

void Sha256::Update(std::string_view data) {
	if (!data.empty()) {
		Update(reinterpret_cast<const uint8_t *>(data.data()), data.size());
	}
}

std::array<uint8_t, kSha256DigestSize> Sha256::Finalize() {
	const uint64_t total_bits = total_bytes_ << 3U;

	block_[block_len_++] = 0x80U;
	if (block_len_ > 56U) {
		std::memset(block_ + block_len_, 0, kSha256BlockSize - block_len_);
		Compress(block_);
		block_len_ = 0;
	}
	std::memset(block_ + block_len_, 0, 56U - block_len_);
	for (size_t i = 0; i < 8; ++i) {
		block_[56U + i] = static_cast<uint8_t>((total_bits >> (56U - i * 8U)) & 0xFFU);
	}
	Compress(block_);

	std::array<uint8_t, kSha256DigestSize> digest{};
	for (size_t i = 0; i < 8; ++i) {
		digest[i * 4U] = static_cast<uint8_t>((state_[i] >> 24U) & 0xFFU);
		digest[i * 4U + 1U] = static_cast<uint8_t>((state_[i] >> 16U) & 0xFFU);
		digest[i * 4U + 2U] = static_cast<uint8_t>((state_[i] >> 8U) & 0xFFU);
		digest[i * 4U + 3U] = static_cast<uint8_t>(state_[i] & 0xFFU);
	}

	SecureZero(block_, sizeof(block_));
	SecureZero(state_, sizeof(state_));
	block_len_ = 0;
	total_bytes_ = 0;
	return digest;
}

HmacSha256::HmacSha256(std::string_view key) : inner_(), opad_{} {
	std::array<uint8_t, kSha256BlockSize> key_block{};
	if (key.size() > kSha256BlockSize) {
		auto hashed_key = Sha256Bytes(key);
		std::memcpy(key_block.data(), hashed_key.data(), kSha256DigestSize);
		SecureZero(hashed_key.data(), hashed_key.size());
	} else if (!key.empty()) {
		std::memcpy(key_block.data(), key.data(), key.size());
	}

	std::array<uint8_t, kSha256BlockSize> ipad{};
	for (size_t i = 0; i < kSha256BlockSize; ++i) {
		ipad[i] = static_cast<uint8_t>(key_block[i] ^ 0x36U);
		opad_[i] = static_cast<uint8_t>(key_block[i] ^ 0x5CU);
	}

	inner_.Update(ipad.data(), ipad.size());
	SecureZero(key_block.data(), key_block.size());
	SecureZero(ipad.data(), ipad.size());
}

HmacSha256::~HmacSha256() {
	SecureZero(opad_.data(), opad_.size());
}

void HmacSha256::Update(const uint8_t *data, size_t length) {
	inner_.Update(data, length);
}

void HmacSha256::Update(std::string_view data) {
	inner_.Update(data);
}

std::array<uint8_t, kSha256DigestSize> HmacSha256::Finalize() {
	auto inner_digest = inner_.Finalize();
	Sha256 outer;
	outer.Update(opad_.data(), opad_.size());
	outer.Update(inner_digest.data(), inner_digest.size());
	auto mac = outer.Finalize();
	SecureZero(inner_digest.data(), inner_digest.size());
	SecureZero(opad_.data(), opad_.size());
	return mac;
}

std::array<uint8_t, kSha256DigestSize> Sha256Bytes(std::string_view data) {
	Sha256 hasher;
	hasher.Update(data);
	return hasher.Finalize();
}

std::string Sha256HexLower(std::string_view data) {
	const auto digest = Sha256Bytes(data);
	return BytesToHexLower(digest.data(), digest.size());
}

std::array<uint8_t, kSha256DigestSize> HmacSha256Bytes(std::string_view key, std::string_view message) {
	HmacSha256 mac(key);
	mac.Update(message);
	return mac.Finalize();
}

std::string HmacSha256HexLower(std::string_view key, std::string_view message) {
	const auto digest = HmacSha256Bytes(key, message);
	return BytesToHexLower(digest.data(), digest.size());
}

std::string Base64Encode(const uint8_t *data, size_t length) {
	static constexpr char kTable[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	if (length == 0 || data == nullptr) {
		return "";
	}
	std::string out;
	out.reserve(((length + 2U) / 3U) * 4U);

	size_t i = 0;
	while (i + 3U <= length) {
		const uint32_t triple = (static_cast<uint32_t>(data[i]) << 16U) | (static_cast<uint32_t>(data[i + 1U]) << 8U) |
		                        static_cast<uint32_t>(data[i + 2U]);
		out.push_back(kTable[(triple >> 18U) & 0x3FU]);
		out.push_back(kTable[(triple >> 12U) & 0x3FU]);
		out.push_back(kTable[(triple >> 6U) & 0x3FU]);
		out.push_back(kTable[triple & 0x3FU]);
		i += 3U;
	}

	const size_t rem = length - i;
	if (rem == 1U) {
		const uint32_t b0 = static_cast<uint32_t>(data[i]);
		out.push_back(kTable[(b0 >> 2U) & 0x3FU]);
		out.push_back(kTable[(b0 & 0x03U) << 4U]);
		out.push_back('=');
		out.push_back('=');
	} else if (rem == 2U) {
		const uint32_t b0 = static_cast<uint32_t>(data[i]);
		const uint32_t b1 = static_cast<uint32_t>(data[i + 1U]);
		out.push_back(kTable[(b0 >> 2U) & 0x3FU]);
		out.push_back(kTable[((b0 & 0x03U) << 4U) | ((b1 >> 4U) & 0x0FU)]);
		out.push_back(kTable[(b1 & 0x0FU) << 2U]);
		out.push_back('=');
	}
	return out;
}

bool ConstantTimeEquals(const uint8_t *a, const uint8_t *b, size_t length) {
	if (length == 0) {
		return true;
	}
	if (a == nullptr || b == nullptr) {
		return false;
	}
	uint8_t diff = 0;
	for (size_t i = 0; i < length; ++i) {
		diff |= static_cast<uint8_t>(a[i] ^ b[i]);
	}
	volatile uint8_t barrier = diff;
	return barrier == 0;
}

bool ConstantTimeEquals(std::string_view a, std::string_view b) {
	if (a.size() != b.size()) {
		return false;
	}
	return ConstantTimeEquals(reinterpret_cast<const uint8_t *>(a.data()),
	                          reinterpret_cast<const uint8_t *>(b.data()), a.size());
}

bool VerifyWebhook(std::string_view payload, std::string_view signature_header, std::string_view secret,
                   int64_t now_timestamp, int64_t tolerance_seconds) {
	if (secret.empty() || tolerance_seconds < 0 || signature_header.empty()) {
		return false;
	}

	bool has_t = false;
	int64_t t_val = 0;
	std::string_view t_str;
	std::vector<std::array<uint8_t, kSha256DigestSize>> v1_candidates;
	v1_candidates.reserve(2);

	size_t pos = 0;
	size_t segments = 0;
	while (true) {
		const size_t comma = signature_header.find(',', pos);
		const std::string_view part = (comma == std::string_view::npos)
		                                  ? signature_header.substr(pos)
		                                  : signature_header.substr(pos, comma - pos);
		if (part.empty()) {
			return false;
		}
		if (++segments > kMaxWebhookSegments) {
			return false;
		}

		const size_t eq = part.find('=');
		if (eq == std::string_view::npos) {
			return false;
		}
		const std::string_view key = part.substr(0, eq);
		const std::string_view val = part.substr(eq + 1U);

		if (key == "t") {
			if (has_t) {
				return false;
			}
			if (!ParseNonNegativeInt64Strict(val, t_val)) {
				return false;
			}
			has_t = true;
			t_str = val;
		} else if (key == "v1") {
			std::array<uint8_t, kSha256DigestSize> decoded{};
			if (!DecodeLowerHex32(val, decoded)) {
				return false;
			}
			v1_candidates.push_back(decoded);
		} else {
			return false;
		}

		if (comma == std::string_view::npos) {
			break;
		}
		pos = comma + 1U;
	}

	if (!has_t || v1_candidates.empty()) {
		return false;
	}

	// Overflow-safe |now_timestamp - t_val| comparison across the full int64_t range.
	const uint64_t diff = (now_timestamp >= t_val)
	                          ? (static_cast<uint64_t>(now_timestamp) - static_cast<uint64_t>(t_val))
	                          : (static_cast<uint64_t>(t_val) - static_cast<uint64_t>(now_timestamp));
	if (diff > static_cast<uint64_t>(tolerance_seconds)) {
		return false;
	}

	HmacSha256 mac(secret);
	mac.Update(t_str);
	mac.Update(".");
	mac.Update(payload);
	const auto expected = mac.Finalize();

	uint8_t matched = 0;
	for (const auto &candidate : v1_candidates) {
		matched = static_cast<uint8_t>(matched | (ConstantTimeEquals(expected.data(), candidate.data(), expected.size()) ? 1U : 0U));
	}
	return matched != 0;
}

bool SignRequest(std::string_view method, std::string_view path, std::string_view query, std::string_view body,
                 int64_t timestamp, std::string_view api_key, std::string_view api_secret,
                 std::string &out_authorization, std::string &out_error) {
	if (method.empty() || method.size() > kMaxMethodLength) {
		out_error = "HTTP method must be a non-empty ASCII token (1-32 letters)";
		return false;
	}
	std::string upper_method;
	upper_method.resize(method.size());
	for (size_t i = 0; i < method.size(); ++i) {
		const unsigned char c = static_cast<unsigned char>(method[i]);
		if (c >= 'a' && c <= 'z') {
			upper_method[i] = static_cast<char>(c - ('a' - 'A'));
		} else if (c >= 'A' && c <= 'Z') {
			upper_method[i] = static_cast<char>(c);
		} else {
			out_error = "HTTP method contains invalid or control characters";
			return false;
		}
	}

	if (path.empty() || path[0] != '/') {
		out_error = "request path must start with '/'";
		return false;
	}
	if (HasControlOrSpaceAscii(path)) {
		out_error = "request path must not contain control characters or whitespace";
		return false;
	}
	if (path.find('?') != std::string_view::npos || path.find('#') != std::string_view::npos) {
		out_error = "request path must not contain query '?' or fragment '#'; pass query separately";
		return false;
	}

	if (!query.empty()) {
		if (query[0] != '?' || query.size() == 1U) {
			out_error = "non-empty query string must start with '?' and include at least one parameter";
			return false;
		}
		if (HasControlOrSpaceAscii(query)) {
			out_error = "query string must not contain control characters or whitespace";
			return false;
		}
		if (query.find('#') != std::string_view::npos) {
			out_error = "query string must not contain fragment '#'";
			return false;
		}
	}

	if (timestamp < 0) {
		out_error = "timestamp must be a non-negative Unix epoch in seconds";
		return false;
	}

	if (api_key.empty()) {
		out_error = "api_key must not be empty";
		return false;
	}
	for (char ch : api_key) {
		const unsigned char c = static_cast<unsigned char>(ch);
		if (c <= 0x20U || c >= 0x7FU || c == ':') {
			out_error = "api_key contains invalid characters, whitespace, control characters, or ':'";
			return false;
		}
	}

	if (api_secret.empty()) {
		out_error = "api_secret must not be empty";
		return false;
	}

	const std::string ts_str = std::to_string(timestamp);
	const std::string body_hash = body.empty() ? std::string() : Sha256HexLower(body);

	HmacSha256 mac(api_secret);
	mac.Update(ts_str);
	mac.Update("\n");
	mac.Update(upper_method);
	mac.Update("\n");
	mac.Update(path);
	mac.Update("\n");
	mac.Update(query);
	mac.Update("\n");
	mac.Update(body_hash);
	const auto digest = mac.Finalize();

	const std::string sig_b64 = Base64Encode(digest.data(), digest.size());
	out_authorization.clear();
	out_authorization.reserve(12U + api_key.size() + 1U + sig_b64.size());
	out_authorization.append("HMAC-SHA256 ");
	out_authorization.append(api_key.data(), api_key.size());
	out_authorization.push_back(':');
	out_authorization.append(sig_b64);
	return true;
}

bool CheckoutUrl(std::string_view invoice_id, std::string &out_url, std::string &out_error) {
	if (invoice_id.empty() || invoice_id.size() > kMaxInvoiceIdLength) {
		out_error = "invoice_id must be 1-128 ASCII characters matching ^[A-Za-z0-9_-]{1,128}$";
		return false;
	}
	for (char ch : invoice_id) {
		const unsigned char c = static_cast<unsigned char>(ch);
		const bool valid =
		    (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
		if (!valid) {
			out_error = "invoice_id must match ^[A-Za-z0-9_-]{1,128}$";
			return false;
		}
	}
	static constexpr std::string_view kPrefix = "https://checkout.paymos.io/invoice/";
	out_url.clear();
	out_url.reserve(kPrefix.size() + invoice_id.size());
	out_url.append(kPrefix.data(), kPrefix.size());
	out_url.append(invoice_id.data(), invoice_id.size());
	return true;
}

std::optional<int32_t> AssetDecimals(std::string_view asset) {
	char buf[8];
	size_t len = 0;
	if (!NormalizeAsciiAlnumUpper(asset, buf, sizeof(buf), len)) {
		return std::nullopt;
	}
	const std::string_view norm(buf, len);
	// 4 supported stablecoins: 2 invoice decimal places
	if (norm == "USDT" || norm == "USDC" || norm == "USD1" || norm == "DAI") {
		return 2;
	}
	// 1 gold-backed asset: 6 invoice decimal places
	if (norm == "XAUT") {
		return 6;
	}
	return std::nullopt;
}

bool IsSupportedAsset(std::string_view asset) {
	return AssetDecimals(asset).has_value();
}

bool IsWithdrawalNetwork(std::string_view network) {
	char buf[16];
	size_t len = 0;
	if (!NormalizeAsciiAlnumUpper(network, buf, sizeof(buf), len)) {
		return false;
	}
	const std::string_view norm(buf, len);
	// Exact 11 supported mainnet withdrawal networks (NEAR and SUI are deposit-only)
	return norm == "TRC20" || norm == "ERC20" || norm == "BEP20" || norm == "POLYGON" || norm == "ARBITRUM" ||
	       norm == "OPTIMISM" || norm == "BASE" || norm == "TON" || norm == "AVAX" || norm == "SOL" ||
	       norm == "PLASMA";
}

bool IsSupportedNetwork(std::string_view network) {
	if (IsWithdrawalNetwork(network)) {
		return true;
	}
	char buf[16];
	size_t len = 0;
	if (!NormalizeAsciiAlnumUpper(network, buf, sizeof(buf), len)) {
		return false;
	}
	const std::string_view norm(buf, len);
	// Deposit-only mainnet networks (bringing total deposit networks to 13)
	return norm == "NEAR" || norm == "SUI";
}

std::optional<int32_t> FiatDecimals(std::string_view currency) {
	char buf[4];
	size_t len = 0;
	if (!NormalizeAsciiAlnumUpper(currency, buf, 3U, len) || len != 3U) {
		return std::nullopt;
	}
	// ISO 4217 codes are strictly 3 ASCII letters
	for (size_t i = 0; i < 3U; ++i) {
		if (buf[i] < 'A' || buf[i] > 'Z') {
			return std::nullopt;
		}
	}
	const std::string_view norm(buf, 3U);

	// 4 zero-decimal currencies
	if (norm == "JPY" || norm == "KRW" || norm == "VND" || norm == "CLP") {
		return 0;
	}
	// 2 three-decimal currencies
	if (norm == "BHD" || norm == "KWD") {
		return 3;
	}
	// 39 two-decimal currencies (45 supported ISO 4217 currencies total)
	static constexpr std::array<std::string_view, 39> kTwoDecimalFiat = {{
	    "AED", "ARS", "AUD", "BDT", "BMD", "BRL", "CAD", "CHF", "CNY", "CZK", "DKK", "EUR", "GBP",
	    "GEL", "HKD", "HUF", "IDR", "ILS", "INR", "LKR", "MMK", "MXN", "MYR", "NGN", "NOK", "NZD",
	    "PHP", "PKR", "PLN", "RUB", "SAR", "SEK", "SGD", "THB", "TRY", "TWD", "UAH", "USD", "ZAR",
	}};
	if (std::binary_search(kTwoDecimalFiat.begin(), kTwoDecimalFiat.end(), norm)) {
		return 2;
	}
	return std::nullopt;
}

} // namespace paymos
