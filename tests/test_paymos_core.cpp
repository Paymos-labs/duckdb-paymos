#include "paymos_core.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_failures = 0;
int g_assertions = 0;

void Expect(bool condition, const char *expr, int line, const std::string &detail = "") {
	++g_assertions;
	if (!condition) {
		++g_failures;
		std::cerr << "FAIL [line " << line << "]: " << expr;
		if (!detail.empty()) {
			std::cerr << " (" << detail << ")";
		}
		std::cerr << "\n";
	}
}

#define EXPECT_TRUE(expr) Expect(static_cast<bool>(expr), #expr, __LINE__)
#define EXPECT_FALSE(expr) Expect(!static_cast<bool>(expr), "!(" #expr ")", __LINE__)
#define EXPECT_EQ(a, b)                                                                                                \
	do {                                                                                                               \
		const auto &_a = (a);                                                                                          \
		const auto &_b = (b);                                                                                          \
		if (!(_a == _b)) {                                                                                             \
			++g_assertions;                                                                                            \
			++g_failures;                                                                                              \
			std::cerr << "FAIL [line " << __LINE__ << "]: " #a " == " #b "\n";                                         \
		} else {                                                                                                       \
			++g_assertions;                                                                                            \
		}                                                                                                              \
	} while (false)

void TestCryptoPrimitives() {
	// RFC 6234 / FIPS 180-4 SHA-256 Known Answer Tests
	EXPECT_EQ(paymos::Sha256HexLower(""),
	          std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
	EXPECT_EQ(paymos::Sha256HexLower("abc"),
	          std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
	EXPECT_EQ(paymos::Sha256HexLower("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
	          std::string("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));

	// Boundary block lengths: 55, 56, 63, 64, 65 bytes
	const std::string s55(55, 'a');
	const std::string s56(56, 'a');
	const std::string s63(63, 'a');
	const std::string s64(64, 'a');
	const std::string s65(65, 'a');
	EXPECT_EQ(paymos::Sha256HexLower(s55),
	          std::string("9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"));
	EXPECT_EQ(paymos::Sha256HexLower(s56),
	          std::string("b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"));
	EXPECT_EQ(paymos::Sha256HexLower(s63),
	          std::string("7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"));
	EXPECT_EQ(paymos::Sha256HexLower(s64),
	          std::string("ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"));
	EXPECT_EQ(paymos::Sha256HexLower(s65),
	          std::string("635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"));

	// Streaming SHA-256 matches one-shot with embedded NUL bytes
	const std::string with_nul("abc\0def", 7);
	paymos::Sha256 stream_hasher;
	stream_hasher.Update(std::string_view(with_nul.data(), 4));
	stream_hasher.Update(std::string_view(with_nul.data() + 4, 3));
	EXPECT_EQ(stream_hasher.Finalize(), paymos::Sha256Bytes(with_nul));

	// RFC 4231 / RFC 2104 HMAC-SHA256 Test Cases (short, exact 64-byte block, >64-byte, and empty key)
	{
		const std::string key(20, '\x0b');
		EXPECT_EQ(paymos::HmacSha256HexLower(key, "Hi There"),
		          std::string("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
	}
	EXPECT_EQ(paymos::HmacSha256HexLower("Jefe", "what do ya want for nothing?"),
	          std::string("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
	{
		const std::string block_key(64, '\x5a');
		EXPECT_EQ(paymos::HmacSha256HexLower(block_key, "exact block size key"),
		          std::string("3785d017368ba79106199f48618d041e43762a95862ef990a61994162d28ba99"));
	}
	EXPECT_EQ(paymos::HmacSha256HexLower("", "empty key message"),
	          std::string("d6a80de4f37ab194b8fdc49394b4046bdcfe6900d69b204e1942c74351aa62a6"));
	{
		const std::string long_key(131, '\xaa');
		EXPECT_EQ(paymos::HmacSha256HexLower(long_key, "Test Using Larger Than Block-Size Key - Hash Key First"),
		          std::string("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
	}

	// RFC 4648 Base64 Test Vectors
	auto b64 = [](std::string_view s) {
		return paymos::Base64Encode(reinterpret_cast<const uint8_t *>(s.data()), s.size());
	};
	EXPECT_EQ(b64(""), std::string(""));
	EXPECT_EQ(b64("f"), std::string("Zg=="));
	EXPECT_EQ(b64("fo"), std::string("Zm8="));
	EXPECT_EQ(b64("foo"), std::string("Zm9v"));
	EXPECT_EQ(b64("foob"), std::string("Zm9vYg=="));
	EXPECT_EQ(b64("fooba"), std::string("Zm9vYmE="));
	EXPECT_EQ(b64("foobar"), std::string("Zm9vYmFy"));

	// Constant-time comparison
	EXPECT_TRUE(paymos::ConstantTimeEquals("abc", "abc"));
	EXPECT_FALSE(paymos::ConstantTimeEquals("abc", "abd"));
	EXPECT_FALSE(paymos::ConstantTimeEquals("abc", "ab"));
	EXPECT_TRUE(paymos::ConstantTimeEquals("", ""));
}

void TestContractRequestSigningVectors() {
	// Conformance vectors 1-3 from Paymos SDK contract (X-Request-Timestamp + Authorization: HMAC-SHA256 ...)
	std::string auth;
	std::string err;

	// [1] post_signing
	EXPECT_EQ(paymos::Sha256HexLower("{\"amount\":\"10.00\"}"),
	          std::string("e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"));
	EXPECT_TRUE(paymos::SignRequest("POST", "/v1/invoices", "", "{\"amount\":\"10.00\"}", 1700000000, "pk_test_key",
	                                "sk_test_secret", auth, err));
	EXPECT_EQ(auth, std::string("HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="));

	// Lowercase method normalizes to UPPERCASE identically
	std::string auth_lower;
	EXPECT_TRUE(paymos::SignRequest("post", "/v1/invoices", "", "{\"amount\":\"10.00\"}", 1700000000, "pk_test_key",
	                                "sk_test_secret", auth_lower, err));
	EXPECT_EQ(auth_lower, auth);

	// [2] post_empty_body_signing (body_hash MUST be empty string "", never sha256("") = e3b0c442...)
	EXPECT_TRUE(paymos::SignRequest("POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "", "", 1700000000,
	                                "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_EQ(auth, std::string("HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="));

	// [3] get_query_signing
	EXPECT_TRUE(paymos::SignRequest("GET", "/v1/invoices",
	                                "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over", "", 1700000000,
	                                "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_EQ(auth, std::string("HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="));

	// UTF-8 multi-byte body hashes exact UTF-8 bytes
	const std::string utf8_body = "{\"note\":\"caf\xC3\xA9 \xE2\x82\xAC\"}";
	EXPECT_EQ(paymos::Sha256HexLower(utf8_body),
	          std::string("d6ce3a0c44760cb7805e5f52327742483e6cea5258d92e9f99d6dd8204cd9e16"));
	EXPECT_TRUE(paymos::SignRequest("POST", "/v1/invoices", "", utf8_body, 1700000000, "pk_test_key", "sk_test_secret",
	                                auth, err));
	EXPECT_EQ(auth, std::string("HMAC-SHA256 pk_test_key:qaC0c4qb6OQSL3fz3mOELzhlckYk4gx0Xs35tFteo1U="));
}

void TestContractWebhookVectors() {
	// [4] Canonical multi-v1 rotation webhook vector
	const std::string_view wh_secret = "whsec_test_secret";
	const std::string_view wh_body =
	    "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{"
	    "\"invoice_id\":\"inv_123\"}}";
	const std::string_view wh_header =
	    "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
	    "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
	EXPECT_TRUE(paymos::VerifyWebhook(wh_body, wh_header, wh_secret, 1700000000, 300));
	EXPECT_TRUE(paymos::VerifyWebhook(wh_body, wh_header, wh_secret, 1700000000)); // default tolerance = 300

	// [5..20] All 16 TON webhook conformance vectors (raw, friendly, v1, v2)
	struct TonVector {
		const char *name;
		const char *header;
		const char *raw_body;
	};
	const std::string_view ton_secret = "whsec_sdk_fixture";
	const int64_t ton_now = 1700000000;
	const std::array<TonVector, 16> ton_vectors = {{
	    {"invoice_raw",
	     "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
	     "{\"event_id\":\"evt_invoice_raw\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,"
	     "\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\","
	     "\"currency\":\"USDT\",\"address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\","
	     "\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\","
	     "\"expected\":\"10.50\"}}}"},
	    {"withdrawal_raw",
	     "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
	     "{\"event_id\":\"evt_withdrawal_raw\",\"event_type\":\"withdrawal.completed\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,"
	     "\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\","
	     "\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}"},
	    {"refund_raw",
	     "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
	     "{\"event_id\":\"evt_refund_raw\",\"event_type\":\"withdrawal.completed\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\","
	     "\"mode\":\"overpayment\",\"external_order_id\":\"refund-order-1\",\"status\":\"completed\",\"is_final\":true,"
	     "\"is_test\":false,\"amount\":\"10.50\",\"currency\":\"USDT\",\"network\":\"TON\","
	     "\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\","
	     "\"first_sender\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\","
	     "\"created_at\":1700000000,\"completed_at\":1700000000}}"},
	    {"channel_deposit_raw",
	     "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
	     "{\"event_id\":\"evt_channel_deposit_raw\",\"event_type\":\"payment_channel.deposit.confirmed\","
	     "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\","
	     "\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\","
	     "\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\","
	     "\"source_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\","
	     "\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}"},
	    {"invoice_friendly",
	     "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
	     "{\"event_id\":\"evt_invoice_friendly\",\"event_type\":\"invoice.paid\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,"
	     "\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\","
	     "\"address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\","
	     "\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"expected\":\"10.50\"}}}"},
	    {"withdrawal_friendly",
	     "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
	     "{\"event_id\":\"evt_withdrawal_friendly\",\"event_type\":\"withdrawal.completed\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,"
	     "\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\","
	     "\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}"},
	    {"refund_friendly",
	     "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
	     "{\"event_id\":\"evt_refund_friendly\",\"event_type\":\"withdrawal.completed\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\","
	     "\"mode\":\"overpayment\",\"external_order_id\":\"refund-order-1\",\"status\":\"completed\",\"is_final\":true,"
	     "\"is_test\":false,\"amount\":\"10.50\",\"currency\":\"USDT\",\"network\":\"TON\","
	     "\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\","
	     "\"first_sender\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"created_at\":1700000000,"
	     "\"completed_at\":1700000000,\"type\":\"refund\",\"project_id\":\"prj_1\"}}"},
	    {"channel_deposit_friendly",
	     "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
	     "{\"event_id\":\"evt_channel_deposit_friendly\",\"event_type\":\"payment_channel.deposit.confirmed\","
	     "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\","
	     "\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\","
	     "\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\","
	     "\"source_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\","
	     "\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}"},
	    {"invoice_v1",
	     "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
	     "{\"event_id\":\"evt_invoice_v1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,"
	     "\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\","
	     "\"currency\":\"USDT\",\"address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\","
	     "\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\","
	     "\"expected\":\"10.50\"}}}"},
	    {"withdrawal_v1",
	     "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
	     "{\"event_id\":\"evt_withdrawal_v1\",\"event_type\":\"withdrawal.completed\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,"
	     "\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\","
	     "\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}"},
	    {"refund_v1",
	     "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
	     "{\"event_id\":\"evt_refund_v1\",\"event_type\":\"withdrawal.completed\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"type\":\"refund\","
	     "\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\","
	     "\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\","
	     "\"first_sender\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}"},
	    {"channel_deposit_v1",
	     "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
	     "{\"event_id\":\"evt_channel_deposit_v1\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,"
	     "\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\","
	     "\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\","
	     "\"source_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\","
	     "\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}"},
	    {"invoice_v2",
	     "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
	     "{\"event_id\":\"evt_invoice_v2\",\"event_type\":\"invoice.paid\",\"version\":2,\"occurred_at\":1700000000,"
	     "\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\","
	     "\"currency\":\"USDT\",\"address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\","
	     "\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"expected\":\"10.50\"}}}"},
	    {"withdrawal_v2",
	     "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
	     "{\"event_id\":\"evt_withdrawal_v2\",\"event_type\":\"withdrawal.completed\",\"version\":2,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,"
	     "\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\","
	     "\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}"},
	    {"refund_v2",
	     "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
	     "{\"event_id\":\"evt_refund_v2\",\"event_type\":\"withdrawal.completed\",\"version\":2,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"type\":\"refund\","
	     "\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\","
	     "\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\","
	     "\"first_sender\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}"},
	    {"channel_deposit_v2",
	     "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
	     "{\"event_id\":\"evt_channel_deposit_v2\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":2,"
	     "\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,"
	     "\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\","
	     "\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\","
	     "\"source_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\","
	     "\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}"},
	}};

	for (const auto &tv : ton_vectors) {
		Expect(paymos::VerifyWebhook(tv.raw_body, tv.header, ton_secret, ton_now, 300), "TON vector verify", __LINE__,
		       tv.name);
		// Wrong secret must fail
		Expect(!paymos::VerifyWebhook(tv.raw_body, tv.header, "whsec_wrong", ton_now, 300), "TON vector wrong secret",
		       __LINE__, tv.name);
		// Tampered body must fail
		std::string tampered = std::string(tv.raw_body) + " ";
		Expect(!paymos::VerifyWebhook(tampered, tv.header, ton_secret, ton_now, 300), "TON vector tampered", __LINE__,
		       tv.name);
	}
}

void TestAdversarialWebhookVerification() {
	const std::string_view secret = "whsec_test_secret";
	const std::string_view body =
	    "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{"
	    "\"invoice_id\":\"inv_123\"}}";
	const std::string_view valid_sig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
	const std::string valid_header = "t=1700000000,v1=" + std::string(valid_sig);

	// Exact tolerance boundaries (past and future)
	EXPECT_TRUE(paymos::VerifyWebhook(body, valid_header, secret, 1700000300, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, 1700000301, 300));
	EXPECT_TRUE(paymos::VerifyWebhook(body, valid_header, secret, 1699999700, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, 1699999699, 300));
	EXPECT_TRUE(paymos::VerifyWebhook(body, valid_header, secret, 1700000000, 0));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, 1700000001, 0));

	// Secret rotation ordering (valid first, valid second, valid third)
	const std::string fake_sig(64, '0');
	EXPECT_TRUE(paymos::VerifyWebhook(body, "t=1700000000,v1=" + std::string(valid_sig) + ",v1=" + fake_sig, secret,
	                                  1700000000, 300));
	EXPECT_TRUE(paymos::VerifyWebhook(body, "v1=" + fake_sig + ",t=1700000000,v1=" + std::string(valid_sig), secret,
	                                  1700000000, 300));

	// Overflow-safe timestamp subtraction (must not UB under UBSan)
	constexpr int64_t kMin64 = std::numeric_limits<int64_t>::min();
	constexpr int64_t kMax64 = std::numeric_limits<int64_t>::max();
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, kMin64, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, kMax64, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, kMin64, kMax64));

	// Valid signature at t=INT64_MAX and t=0
	{
		const std::string max_t = std::to_string(kMax64);
		const std::string sig = paymos::HmacSha256HexLower(secret, max_t + "." + std::string(body));
		EXPECT_TRUE(paymos::VerifyWebhook(body, "t=" + max_t + ",v1=" + sig, secret, kMax64, 0));
		EXPECT_FALSE(paymos::VerifyWebhook(body, "t=" + max_t + ",v1=" + sig, secret, kMin64, kMax64));
	}
	{
		const std::string sig0 = paymos::HmacSha256HexLower(secret, "0." + std::string(body));
		EXPECT_TRUE(paymos::VerifyWebhook(body, "t=0,v1=" + sig0, secret, 0, 0));
	}

	// Reject malformed headers, empty secret, negative tolerance, uppercase hex, whitespace, duplicates
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, "", 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, 1700000000, -1));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "", secret, 1700000000, 300));
	// Duplicate t=
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000,t=1700000000,v1=" + std::string(valid_sig), secret,
	                                   1700000000, 300));
	// Non-ASCII-digit t= (negative, plus sign, alpha, overflowing)
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=-1700000000,v1=" + std::string(valid_sig), secret, 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=+1700000000,v1=" + std::string(valid_sig), secret, 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=170000000a,v1=" + std::string(valid_sig), secret, 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=9223372036854775808,v1=" + std::string(valid_sig), secret, kMax64,
	                                   kMax64));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=,v1=" + std::string(valid_sig), secret, 1700000000, 300));
	// Leading-zero timestamp rejected to prevent parser differentials
	{
		const std::string lz_sig = paymos::HmacSha256HexLower(secret, "01700000000." + std::string(body));
		EXPECT_FALSE(paymos::VerifyWebhook(body, "t=01700000000,v1=" + lz_sig, secret, 1700000000, 300));
		EXPECT_FALSE(paymos::VerifyWebhook(body, "t=00,v1=" + std::string(valid_sig), secret, 0, 300));
	}
	// Uppercase hex in v1 (alone or mixed with valid v1)
	const std::string upper_sig = "8F62822925C2D12AF1B822EDCC1E9392CE064C20D003CBBC11F131485348005B";
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000,v1=" + upper_sig, secret, 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header + ",v1=" + upper_sig, secret, 1700000000, 300));
	// Wrong-length v1 (63 and 65 chars)
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000,v1=" + std::string(valid_sig.substr(0, 63)), secret,
	                                   1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000,v1=" + std::string(valid_sig) + "0", secret, 1700000000,
	                                   300));
	// Unknown / malformed keys
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header + ",v2=" + std::string(valid_sig), secret, 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header + ",foo=bar", secret, 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000", secret, 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "v1=" + std::string(valid_sig), secret, 1700000000, 300));
	// Leading/trailing whitespace or empty segments
	EXPECT_FALSE(paymos::VerifyWebhook(body, " " + valid_header, secret, 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header + " ", secret, 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000, v1=" + std::string(valid_sig), secret, 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000 ,v1=" + std::string(valid_sig), secret, 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header + ",", secret, 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "," + valid_header, secret, 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000,,v1=" + std::string(valid_sig), secret, 1700000000, 300));
	// Embedded NUL in header
	const std::string nul_header = valid_header + std::string("\0", 1);
	EXPECT_FALSE(paymos::VerifyWebhook(body, nul_header, secret, 1700000000, 300));
	// Embedded NUL in payload verifies only against exact NUL-preserving HMAC
	const std::string nul_body("{\"a\":\"x\0y\"}", 11);
	const std::string nul_sig = paymos::HmacSha256HexLower(secret, "1700000000." + nul_body);
	EXPECT_TRUE(paymos::VerifyWebhook(nul_body, "t=1700000000,v1=" + nul_sig, secret, 1700000000, 300));
	EXPECT_FALSE(paymos::VerifyWebhook("{\"a\":\"x", "t=1700000000,v1=" + nul_sig, secret, 1700000000, 300));
}

void TestAdversarialSignRequest() {
	std::string auth;
	std::string err;

	// Control characters (CRLF, LF, NUL) rejected in method, path, query, api_key
	EXPECT_FALSE(paymos::SignRequest("GET\r\n", "/v1/time", "", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET\n", "/v1/time", "", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest(std::string_view("GE\0T", 4), "/v1/time", "", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("", "/v1/time", "", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));

	EXPECT_FALSE(paymos::SignRequest("GET", "v1/time", "", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "", "", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/time\r\nX-Injected: 1", "", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/time\n", "", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", std::string_view("/v1/\0time", 9), "", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices?limit=1", "", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));

	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices", "limit=50", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices", "?", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices", "?a=1#frag", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices", "?a=1\r\n", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices", "?a=1\n", "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices", std::string_view("?a=\0", 4), "", 1700000000, "pk_test_key", "sk_test_secret", auth, err));

	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/time", "", "", -1, "pk_test_key", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/time", "", "", 1700000000, "", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/time", "", "", 1700000000, "pk_test_key", "", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/time", "", "", 1700000000, "pk_test:bad", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/time", "", "", 1700000000, "pk_test\r\n", "sk_test_secret", auth, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/time", "", "", 1700000000, std::string_view("pk_\0key", 7), "sk_test_secret", auth, err));
}

void TestCheckoutUrl() {
	std::string url;
	std::string err;

	EXPECT_TRUE(paymos::CheckoutUrl("inv_74BPZFhr9qy9Uz2fbRkdJX", url, err));
	EXPECT_EQ(url, std::string("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX"));

	EXPECT_TRUE(paymos::CheckoutUrl("a", url, err));
	EXPECT_EQ(url, std::string("https://checkout.paymos.io/invoice/a"));

	const std::string max128(128, 'Z');
	EXPECT_TRUE(paymos::CheckoutUrl(max128, url, err));
	EXPECT_EQ(url, "https://checkout.paymos.io/invoice/" + max128);

	// Reject empty, >128, path traversal, slashes, query/fragment, whitespace, control chars, non-ASCII
	EXPECT_FALSE(paymos::CheckoutUrl("", url, err));
	EXPECT_FALSE(paymos::CheckoutUrl(std::string(129, 'A'), url, err));
	EXPECT_FALSE(paymos::CheckoutUrl("../admin", url, err));
	EXPECT_FALSE(paymos::CheckoutUrl("inv/123", url, err));
	EXPECT_FALSE(paymos::CheckoutUrl("inv\\123", url, err));
	EXPECT_FALSE(paymos::CheckoutUrl("inv_1?foo=bar", url, err));
	EXPECT_FALSE(paymos::CheckoutUrl("inv_1#frag", url, err));
	EXPECT_FALSE(paymos::CheckoutUrl("inv_1%2F2", url, err));
	EXPECT_FALSE(paymos::CheckoutUrl(" inv_1", url, err));
	EXPECT_FALSE(paymos::CheckoutUrl("inv_1 ", url, err));
	EXPECT_FALSE(paymos::CheckoutUrl("inv_1\r\n", url, err));
	EXPECT_FALSE(paymos::CheckoutUrl(std::string_view("inv_\0x", 6), url, err));
	EXPECT_FALSE(paymos::CheckoutUrl("inv_\xC3\xA9", url, err));
}

void TestAssetsAndNetworks() {
	// Exact 5 supported assets: 4 stablecoins (2 decimals) + 1 gold-backed XAUT (6 decimals)
	for (const char *sc : {"USDT", "USDC", "USD1", "DAI", "usdt", "UsDc", "usd1", "dai"}) {
		EXPECT_TRUE(paymos::IsSupportedAsset(sc));
		EXPECT_EQ(paymos::AssetDecimals(sc), std::optional<int32_t>(2));
	}
	for (const char *gold : {"XAUT", "xaut", "XauT"}) {
		EXPECT_TRUE(paymos::IsSupportedAsset(gold));
		EXPECT_EQ(paymos::AssetDecimals(gold), std::optional<int32_t>(6));
	}
	const std::array<std::string_view, 11> bad_assets = {
	    "", "BTC", "ETH", "TRX", "SOL", "USD", " USDT", "USDT ", "USDT\n",
	    std::string_view("US\0DT", 5), std::string_view("USDT\0", 5),
	};
	for (std::string_view bad : bad_assets) {
		EXPECT_FALSE(paymos::IsSupportedAsset(bad));
		EXPECT_FALSE(paymos::AssetDecimals(bad).has_value());
	}

	// Exact 13 deposit networks vs 11 withdrawal networks (NEAR and SUI are deposit-only)
	const std::array<const char *, 11> withdrawal_nets = {
	    "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE", "TON", "AVAX", "SOL", "PLASMA",
	};
	for (const char *net : withdrawal_nets) {
		EXPECT_TRUE(paymos::IsSupportedNetwork(net));
		EXPECT_TRUE(paymos::IsWithdrawalNetwork(net));
	}
	EXPECT_TRUE(paymos::IsSupportedNetwork("trc20"));
	EXPECT_TRUE(paymos::IsWithdrawalNetwork("plasma"));

	// Deposit-only networks
	for (const char *dep_only : {"NEAR", "SUI", "near", "sui"}) {
		EXPECT_TRUE(paymos::IsSupportedNetwork(dep_only));
		EXPECT_FALSE(paymos::IsWithdrawalNetwork(dep_only));
	}

	// Unsupported / malformed networks
	for (const char *bad : {"", "BTC", "ETH", "BSC", "TRON", "SOLANA", "AVALANCHE", " TRC20", "TON ", "TON\n"}) {
		EXPECT_FALSE(paymos::IsSupportedNetwork(bad));
		EXPECT_FALSE(paymos::IsWithdrawalNetwork(bad));
	}
}

void TestFiat45Currencies() {
	const std::array<const char *, 4> zero_dec = {"JPY", "KRW", "VND", "CLP"};
	const std::array<const char *, 2> three_dec = {"BHD", "KWD"};
	const std::array<const char *, 39> two_dec = {
	    "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD", "PLN", "CZK", "DKK", "SEK", "NOK", "HUF",
	    "RUB", "UAH", "GEL", "CNY", "HKD", "INR", "IDR", "MYR", "PHP", "THB", "PKR", "SGD", "BRL",
	    "MXN", "ARS", "TRY", "AED", "ILS", "NGN", "ZAR", "BDT", "BMD", "LKR", "MMK", "SAR", "TWD",
	};

	for (const char *c : zero_dec) {
		EXPECT_EQ(paymos::FiatDecimals(c), std::optional<int32_t>(0));
	}
	for (const char *c : three_dec) {
		EXPECT_EQ(paymos::FiatDecimals(c), std::optional<int32_t>(3));
	}
	for (const char *c : two_dec) {
		EXPECT_EQ(paymos::FiatDecimals(c), std::optional<int32_t>(2));
	}

	// Case-insensitive ASCII check
	EXPECT_EQ(paymos::FiatDecimals("usd"), std::optional<int32_t>(2));
	EXPECT_EQ(paymos::FiatDecimals("jpy"), std::optional<int32_t>(0));
	EXPECT_EQ(paymos::FiatDecimals("kwd"), std::optional<int32_t>(3));

	// Exhaustive 3-letter uppercase sweep: EXACTLY 45 supported ISO 4217 currencies (4 + 2 + 39)
	int total = 0;
	int c0 = 0;
	int c2 = 0;
	int c3 = 0;
	char code[4] = {'A', 'A', 'A', '\0'};
	for (char a = 'A'; a <= 'Z'; ++a) {
		code[0] = a;
		for (char b = 'A'; b <= 'Z'; ++b) {
			code[1] = b;
			for (char c = 'A'; c <= 'Z'; ++c) {
				code[2] = c;
				auto dec = paymos::FiatDecimals(std::string_view(code, 3));
				if (dec.has_value()) {
					++total;
					if (*dec == 0) {
						++c0;
					} else if (*dec == 2) {
						++c2;
					} else if (*dec == 3) {
						++c3;
					} else {
						EXPECT_TRUE(false);
					}
				}
			}
		}
	}
	EXPECT_EQ(total, 45);
	EXPECT_EQ(c0, 4);
	EXPECT_EQ(c2, 39);
	EXPECT_EQ(c3, 2);

	// Reject unsupported fiat, crypto tickers, whitespace, control chars
	for (const char *bad : {"", "US", "USDD", "USDT", "USDC", "XAUT", "OMR", "JOD", "XYZ", " USD", "USD ", "US1"}) {
		EXPECT_FALSE(paymos::FiatDecimals(bad).has_value());
	}
}

} // namespace

int main() {
	TestCryptoPrimitives();
	TestContractRequestSigningVectors();
	TestContractWebhookVectors();
	TestAdversarialWebhookVerification();
	TestAdversarialSignRequest();
	TestCheckoutUrl();
	TestAssetsAndNetworks();
	TestFiat45Currencies();

	if (g_failures == 0) {
		std::cout << "PASS: " << g_assertions << " assertions passed (20/20 contract conformance vectors + adversarial "
		          << "and catalog suites).\n";
		return 0;
	}
	std::cerr << "FAIL: " << g_failures << " failure(s) out of " << g_assertions << " assertions.\n";
	return 1;
}
