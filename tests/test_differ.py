import base64

import pytest

from webhook_doctor.differ import check_response, check_schema, check_signature, diagnose, expected_signature

from .conftest import SECRET, make_capture


def kinds(findings):
    return [(f.kind, f.path) for f in findings]


def test_healthy_payload_has_no_findings(contract, good_body):
    assert diagnose(make_capture(good_body), contract, SECRET) == []


def test_missing_required_field(contract, good_body):
    del good_body["amount"]
    assert kinds(diagnose(make_capture(good_body), contract, SECRET)) == [("missing_field", "$.amount")]


def test_nested_null_object_reported_once(contract, good_body):
    good_body["customer"] = None
    assert kinds(diagnose(make_capture(good_body), contract, SECRET)) == [("unexpected_null", "$.customer")]


def test_numeric_string_is_type_drift(contract, good_body):
    good_body["amount"] = "19.99"
    [finding] = diagnose(make_capture(good_body), contract, SECRET)
    assert (finding.kind, finding.path) == ("type_drift", "$.amount")
    assert "number sent as a string" in finding.message


def test_float_is_not_integer_and_bool_is_not_number():
    schema = {"type": "object", "properties": {"n": {"type": "integer"}, "x": {"type": "number"}}}
    assert kinds(check_schema({"n": 2.5, "x": True}, schema)) == [("type_drift", "$.n"), ("type_drift", "$.x")]
    assert check_schema({"n": 2, "x": 2}, schema) == []


def test_nullable_union_type_accepts_null(contract, good_body):
    good_body["note"] = None
    assert diagnose(make_capture(good_body), contract, SECRET) == []


def test_array_item_paths(contract, good_body):
    good_body["items"] = [{"sku": "A"}, {"qty": 1}]
    assert kinds(diagnose(make_capture(good_body), contract, SECRET)) == [("missing_field", "$.items[1].sku")]


def test_unknown_contract_type_raises():
    with pytest.raises(ValueError, match="unknown type"):
        check_schema(1, {"type": "float"})


def test_invalid_json_body(contract):
    cap = make_capture({}, sign=False)
    cap["body"], cap["body_raw"] = None, "{not json"
    assert ("type_drift", "$") in kinds(diagnose(cap, contract, SECRET))


def test_valid_hmac_signature(contract, good_body):
    assert check_signature(make_capture(good_body), contract["signature"], SECRET) == []


def test_tampered_body_fails_hmac(contract, good_body):
    cap = make_capture(good_body)
    cap["body_raw"] = cap["body_raw"].replace("19.99", "0.01")
    assert kinds(check_signature(cap, contract["signature"], SECRET)) == [("bad_signature", "headers.X-Signature")]


def test_wrong_secret_fails_hmac(contract, good_body):
    assert kinds(check_signature(make_capture(good_body), contract["signature"], "other"))[0][0] == "bad_signature"


def test_missing_signature_header(contract, good_body):
    cap = make_capture(good_body, sign=False)
    assert kinds(diagnose(cap, contract, SECRET)) == [("missing_signature", "headers.X-Signature")]


@pytest.mark.parametrize("value", ["sha1=abcd", "sha256=zz", "sha256=abcd"])
def test_malformed_signature(contract, good_body, value):
    cap = make_capture(good_body, headers={"X-Signature": value})
    assert kinds(check_signature(cap, contract["signature"], SECRET))[0][0] == "malformed_signature"


def test_base64_signature_encoding(good_body):
    cap = make_capture(good_body, sign=False)
    cap["headers"]["x-signature"] = base64.b64encode(expected_signature(SECRET, cap["body_raw"].encode())).decode()
    assert check_signature(cap, {"header": "X-Signature", "encoding": "base64"}, SECRET) == []


def test_signature_without_secret_is_warning(contract, good_body):
    [finding] = check_signature(make_capture(good_body), contract["signature"], None)
    assert (finding.severity, finding.kind) == ("warning", "signature_unverified")


def test_missing_required_header(contract, good_body):
    cap = make_capture(good_body)
    del cap["headers"]["Content-Type"]
    assert kinds(diagnose(cap, contract, SECRET)) == [("missing_header", "headers.Content-Type")]


def test_rate_limit_includes_retry_hints():
    [finding] = check_response({"status": 429, "headers": {"Retry-After": "30", "X-RateLimit-Remaining": "0"}})
    assert finding.kind == "rate_limited"
    assert "Retry-After: 30" in finding.message and "X-RateLimit-Remaining: 0" in finding.message


def test_server_error_timeout_and_latency():
    assert kinds(check_response({"status": 503, "latency_ms": 5000}, 1000)) == [
        ("http_status", "response.status"), ("latency", "response.latency_ms")]
    assert kinds(check_response({"status": None, "error": "timed out after 10s"})) == [("timeout", "response")]
    assert check_response({"status": 200, "latency_ms": 50}, 1000) == []


def test_root_cause_sorted_first(contract, good_body):
    good_body["amount"] = "1"
    cap = make_capture(good_body, sign=False, response={"status": 500, "latency_ms": 10})
    assert [f.kind for f in diagnose(cap, contract, SECRET)] == ["missing_signature", "type_drift", "http_status"]
