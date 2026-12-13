#define DUCKDB_EXTENSION_MAIN

#include "paymos_extension.hpp"
#include "paymos_core.hpp"
#include "duckdb.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/vector_operations/unary_executor.hpp"
#include "duckdb/common/vector_operations/variadic_executor.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/parser/parsed_data/create_scalar_function_info.hpp"

namespace duckdb {

namespace {

inline std::string_view ToStringView(const string_t &s) {
	return std::string_view(s.GetData(), s.GetSize());
}

void PaymosVerifyWebhook4Fun(DataChunk &args, ExpressionState &state, Vector &result) {
	(void)state;
	VariadicExecutor::Execute<bool, string_t, string_t, string_t, int64_t>(
	    args, result, [](string_t payload, string_t signature_header, string_t secret, int64_t now_timestamp) {
		    return paymos::VerifyWebhook(ToStringView(payload), ToStringView(signature_header), ToStringView(secret),
		                                 now_timestamp, paymos::kDefaultWebhookToleranceSeconds);
	    });
}

void PaymosVerifyWebhook5Fun(DataChunk &args, ExpressionState &state, Vector &result) {
	(void)state;
	VariadicExecutor::Execute<bool, string_t, string_t, string_t, int64_t, int64_t>(
	    args, result,
	    [](string_t payload, string_t signature_header, string_t secret, int64_t now_timestamp,
	       int64_t tolerance_seconds) {
		    return paymos::VerifyWebhook(ToStringView(payload), ToStringView(signature_header), ToStringView(secret),
		                                 now_timestamp, tolerance_seconds);
	    });
}

void PaymosSignRequestFun(DataChunk &args, ExpressionState &state, Vector &result) {
	(void)state;
	VariadicExecutor::Execute<string_t, string_t, string_t, string_t, string_t, int64_t, string_t, string_t>(
	    args, result,
	    [&result](string_t method, string_t path, string_t query, string_t body, int64_t timestamp, string_t api_key,
	              string_t api_secret) {
		    std::string auth_header;
		    std::string error_message;
		    if (!paymos::SignRequest(ToStringView(method), ToStringView(path), ToStringView(query), ToStringView(body),
		                             timestamp, ToStringView(api_key), ToStringView(api_secret), auth_header,
		                             error_message)) {
			    throw InvalidInputException("paymos_sign_request: %s", error_message);
		    }
		    return StringVector::AddString(result, auth_header);
	    });
}

void PaymosCheckoutUrlFun(DataChunk &args, ExpressionState &state, Vector &result) {
	(void)state;
	UnaryExecutor::Execute<string_t, string_t>(args.data[0], result, args.size(), [&result](string_t invoice_id) {
		std::string url;
		std::string error_message;
		if (!paymos::CheckoutUrl(ToStringView(invoice_id), url, error_message)) {
			throw InvalidInputException("paymos_checkout_url: %s", error_message);
		}
		return StringVector::AddString(result, url);
	});
}

void PaymosIsSupportedAssetFun(DataChunk &args, ExpressionState &state, Vector &result) {
	(void)state;
	UnaryExecutor::Execute<string_t, bool>(
	    args.data[0], result, args.size(),
	    [](string_t asset) { return paymos::IsSupportedAsset(ToStringView(asset)); });
}

void PaymosAssetDecimalsFun(DataChunk &args, ExpressionState &state, Vector &result) {
	(void)state;
	UnaryExecutor::Execute<string_t, int32_t>(
	    args.data[0], result, args.size(),
	    [](string_t asset) -> optional<int32_t> { return paymos::AssetDecimals(ToStringView(asset)); });
}

void PaymosIsSupportedNetworkFun(DataChunk &args, ExpressionState &state, Vector &result) {
	(void)state;
	UnaryExecutor::Execute<string_t, bool>(
	    args.data[0], result, args.size(),
	    [](string_t network) { return paymos::IsSupportedNetwork(ToStringView(network)); });
}

void PaymosIsWithdrawalNetworkFun(DataChunk &args, ExpressionState &state, Vector &result) {
	(void)state;
	UnaryExecutor::Execute<string_t, bool>(
	    args.data[0], result, args.size(),
	    [](string_t network) { return paymos::IsWithdrawalNetwork(ToStringView(network)); });
}

void PaymosFiatDecimalsFun(DataChunk &args, ExpressionState &state, Vector &result) {
	(void)state;
	UnaryExecutor::Execute<string_t, int32_t>(
	    args.data[0], result, args.size(),
	    [](string_t currency) -> optional<int32_t> { return paymos::FiatDecimals(ToStringView(currency)); });
}

FunctionDescription MakeDescription(vector<LogicalType> param_types, vector<string> param_names, string description,
                                    string example) {
	FunctionDescription desc;
	desc.parameter_types = std::move(param_types);
	desc.parameter_names = std::move(param_names);
	desc.description = std::move(description);
	desc.examples = {std::move(example)};
	desc.categories = {"paymos"};
	return desc;
}

void RegisterDescribedScalar(ExtensionLoader &loader, const char *name, vector<LogicalType> param_types,
                             LogicalType return_type, scalar_function_t fun, bool fallible,
                             vector<string> param_names, string description, string example) {
	ScalarFunction func(Identifier(name), param_types, std::move(return_type), std::move(fun));
	if (fallible) {
		func.SetFallible();
	}
	CreateScalarFunctionInfo info(std::move(func));
	info.on_conflict = OnCreateConflict::ALTER_ON_CONFLICT;
	info.descriptions.push_back(
	    MakeDescription(std::move(param_types), std::move(param_names), std::move(description), std::move(example)));
	loader.RegisterFunction(std::move(info));
}

} // namespace

static void LoadInternal(ExtensionLoader &loader) {
	loader.SetDescription(
	    "Paymos crypto payment webhook verification, HMAC-SHA256 request signing, and asset/network/fiat helpers");

	{
		const vector<LogicalType> sig4 = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
		                                  LogicalType::BIGINT};
		const vector<LogicalType> sig5 = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
		                                  LogicalType::BIGINT, LogicalType::BIGINT};
		ScalarFunctionSet verify_webhook("paymos_verify_webhook");
		verify_webhook.AddFunction(
		    ScalarFunction("paymos_verify_webhook", sig4, LogicalType::BOOLEAN, PaymosVerifyWebhook4Fun));
		verify_webhook.AddFunction(
		    ScalarFunction("paymos_verify_webhook", sig5, LogicalType::BOOLEAN, PaymosVerifyWebhook5Fun));
		CreateScalarFunctionInfo info(std::move(verify_webhook));
		info.on_conflict = OnCreateConflict::ALTER_ON_CONFLICT;
		info.descriptions.push_back(MakeDescription(
		    sig4, {"payload", "signature_header", "secret", "now_timestamp"},
		    "Verify a Paymos X-Webhook-Signature header using constant-time HMAC-SHA256 with the default 300-second "
		    "replay tolerance.",
		    "paymos_verify_webhook(payload, signature_header, secret, 1700000000)"));
		info.descriptions.push_back(MakeDescription(
		    sig5, {"payload", "signature_header", "secret", "now_timestamp", "tolerance_seconds"},
		    "Verify a Paymos X-Webhook-Signature header using constant-time HMAC-SHA256 and an explicit replay "
		    "tolerance in seconds.",
		    "paymos_verify_webhook(payload, signature_header, secret, 1700000000, 300)"));
		loader.RegisterFunction(std::move(info));
	}

	RegisterDescribedScalar(
	    loader, "paymos_sign_request",
	    {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::BIGINT,
	     LogicalType::VARCHAR, LogicalType::VARCHAR},
	    LogicalType::VARCHAR, PaymosSignRequestFun, true,
	    {"method", "path", "query", "body", "timestamp", "api_key", "api_secret"},
	    "Compute the canonical Paymos Authorization header (HMAC-SHA256 {api_key}:{base64_hmac_sha256}) for requests "
	    "to https://api.paymos.io. Non-empty query must begin with '?' and not be bare '?'.",
	    "paymos_sign_request('POST', '/v1/invoices', '', '{\"amount\":\"10.00\"}', 1700000000, 'pk_test_key', "
	    "'sk_test_secret')");

	RegisterDescribedScalar(loader, "paymos_checkout_url", {LogicalType::VARCHAR}, LogicalType::VARCHAR,
	                        PaymosCheckoutUrlFun, true, {"invoice_id"},
	                        "Validate a Paymos invoice ID and return its canonical Hosted Checkout URL.",
	                        "paymos_checkout_url('inv_74BPZFhr9qy9Uz2fbRkdJX')");

	RegisterDescribedScalar(
	    loader, "paymos_is_supported_asset", {LogicalType::VARCHAR}, LogicalType::BOOLEAN, PaymosIsSupportedAssetFun,
	    false, {"asset"},
	    "Return true if asset is one of the 5 supported Paymos assets: 4 stablecoins (USDT, USDC, USD1, DAI) or "
	    "gold-backed XAUT.",
	    "paymos_is_supported_asset('USDT')");

	RegisterDescribedScalar(
	    loader, "paymos_asset_decimals", {LogicalType::VARCHAR}, LogicalType::INTEGER, PaymosAssetDecimalsFun, false,
	    {"asset"},
	    "Return invoice decimal precision for a supported Paymos asset (2 for stablecoins USDT/USDC/USD1/DAI, 6 for "
	    "gold-backed XAUT, NULL otherwise).",
	    "paymos_asset_decimals('XAUT')");

	RegisterDescribedScalar(
	    loader, "paymos_is_supported_network", {LogicalType::VARCHAR}, LogicalType::BOOLEAN,
	    PaymosIsSupportedNetworkFun, false, {"network"},
	    "Return true if network is one of the 13 supported Paymos mainnet deposit networks.",
	    "paymos_is_supported_network('TRC20')");

	RegisterDescribedScalar(
	    loader, "paymos_is_withdrawal_network", {LogicalType::VARCHAR}, LogicalType::BOOLEAN,
	    PaymosIsWithdrawalNetworkFun, false, {"network"},
	    "Return true if network is one of the 11 supported Paymos mainnet withdrawal networks (excludes deposit-only "
	    "NEAR and SUI).",
	    "paymos_is_withdrawal_network('NEAR')");

	RegisterDescribedScalar(
	    loader, "paymos_fiat_decimals", {LogicalType::VARCHAR}, LogicalType::INTEGER, PaymosFiatDecimalsFun, false,
	    {"currency"},
	    "Return ISO 4217 minor-unit decimal precision for the 45 supported Paymos fiat currencies (0 for "
	    "JPY/KRW/VND/CLP, 3 for BHD/KWD, 2 for the remaining 39, NULL otherwise).",
	    "paymos_fiat_decimals('KWD')");
}

void PaymosExtension::Load(ExtensionLoader &loader) {
	LoadInternal(loader);
}

std::string PaymosExtension::Name() {
	return "paymos";
}

std::string PaymosExtension::Version() const {
#ifdef EXT_VERSION_PAYMOS
	return EXT_VERSION_PAYMOS;
#else
	return "1.0.0";
#endif
}

} // namespace duckdb

extern "C" {

DUCKDB_CPP_EXTENSION_ENTRY(paymos, loader) {
	duckdb::LoadInternal(loader);
}
}
