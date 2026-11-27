"""Compare a capture against a contract and classify what is wrong with it."""

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass

from .capture import get_header, raw_body

PY_TYPES = {"string": str, "boolean": bool, "object": dict, "array": list, "null": type(None)}

# Lower number = more likely to be the root cause, so it is listed first.
PRIORITY = {
    "missing_signature": 0, "bad_signature": 0, "malformed_signature": 0,
    "missing_header": 1, "missing_field": 2, "unexpected_null": 2, "type_drift": 3,
    "timeout": 4, "delivery_error": 4, "rate_limited": 4, "http_status": 5,
    "latency": 6, "signature_unverified": 7,
}


@dataclass
class Finding:
    severity: str  # "error" or "warning"
    kind: str
    path: str
    message: str


def json_type(value):
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    for name, py in PY_TYPES.items():
        if isinstance(value, py):
            return name
    return type(value).__name__


def type_matches(value, expected):
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected not in PY_TYPES:
        raise ValueError(f"contract uses unknown type {expected!r}")
    return isinstance(value, PY_TYPES[expected])


def _is_numeric_string(value):
    try:
        float(value)
        return True
    except (TypeError, ValueError):
        return False


def check_schema(value, schema, path="$"):
    """Validate `value` against a JSON Schema subset: type, required, properties, items."""
    types = schema.get("type")
    if isinstance(types, str):
        types = [types]
    if types:
        wanted = "/".join(types)
        if value is None and "null" not in types:
            return [Finding("error", "unexpected_null", path, f"{path} is null; contract expects {wanted}")]
        if not any(type_matches(value, t) for t in types):
            shown = json.dumps(value)
            shown = shown if len(shown) <= 40 else shown[:37] + "..."
            msg = f"{path} is {json_type(value)} {shown}; contract expects {wanted}"
            if isinstance(value, str) and _is_numeric_string(value) and {"integer", "number"} & set(types):
                msg += " (number sent as a string)"
            return [Finding("error", "type_drift", path, msg)]

    findings = []
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                findings.append(Finding("error", "missing_field", f"{path}.{key}", f"required field {path}.{key} is missing"))
        for key, sub in schema.get("properties", {}).items():
            if key in value:
                findings += check_schema(value[key], sub, f"{path}.{key}")
    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value):
            findings += check_schema(item, schema["items"], f"{path}[{i}]")
    return findings


def expected_signature(secret, body):
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).digest()


def check_signature(capture, spec, secret):
    """HMAC-SHA256 over the raw body. `spec` = {header, prefix?, encoding?: hex|base64}."""
    name = spec["header"]
    path = f"headers.{name}"
    value = get_header(capture.get("headers", {}), name)
    if value is None:
        return [Finding("error", "missing_signature", path, f"signature header {name} is missing")]
    prefix = spec.get("prefix", "")
    if not value.startswith(prefix):
        return [Finding("error", "malformed_signature", path, f"{name} should start with {prefix!r}")]
    encoded = value[len(prefix):]
    try:
        if spec.get("encoding", "hex") == "base64":
            given = base64.b64decode(encoded, validate=True)
        else:
            given = bytes.fromhex(encoded)
    except ValueError:
        return [Finding("error", "malformed_signature", path, f"{name} is not valid {spec.get('encoding', 'hex')}")]
    if len(given) != hashlib.sha256().digest_size:
        return [Finding("error", "malformed_signature", path, f"{name} is {len(given)} bytes; HMAC-SHA256 is 32")]
    if secret is None:
        env = spec.get("secret_env", "WEBHOOK_SECRET")
        return [Finding("warning", "signature_unverified", path, f"signature present but not verified: set {env}")]
    if not hmac.compare_digest(given, expected_signature(secret, raw_body(capture))):
        return [Finding("error", "bad_signature", path, f"{name} does not match HMAC-SHA256 of the raw body")]
    return []


def check_headers(capture, required):
    headers = capture.get("headers", {})
    return [
        Finding("error", "missing_header", f"headers.{name}", f"required header {name} is missing")
        for name in required
        if get_header(headers, name) is None
    ]


def check_response(response, max_latency_ms=None):
    """Delivery problems recorded on the capture: errors, status codes, rate limits, latency."""
    if not response:
        return []
    findings = []
    error = response.get("error")
    if error:
        kind = "timeout" if "timed out" in error or error == "timeout" else "delivery_error"
        findings.append(Finding("error", kind, "response", f"delivery failed: {error}"))
    status = response.get("status")
    headers = response.get("headers") or {}
    if status == 429:
        hints = [f"{k}: {v}" for k, v in headers.items() if k.lower() == "retry-after" or k.lower().startswith("x-ratelimit")]
        detail = f" ({', '.join(hints)})" if hints else ""
        findings.append(Finding("error", "rate_limited", "response.status", f"receiver rate-limited the delivery with 429{detail}"))
    elif status is not None and status >= 400:
        findings.append(Finding("error", "http_status", "response.status", f"receiver answered HTTP {status}"))
    latency = response.get("latency_ms")
    if max_latency_ms is not None and latency is not None and latency > max_latency_ms:
        findings.append(Finding("warning", "latency", "response.latency_ms", f"took {latency:.0f} ms; budget is {max_latency_ms} ms"))
    return findings


def diagnose(capture, contract, secret=None):
    """All findings for one capture, most likely root cause first."""
    findings = check_headers(capture, contract.get("headers", {}).get("required", []))
    if "signature" in contract:
        findings += check_signature(capture, contract["signature"], secret)
    if "body" in contract:
        if capture.get("body") is None and "body_raw" in capture and capture["body_raw"].strip():
            findings.append(Finding("error", "type_drift", "$", "body is not valid JSON"))
        else:
            findings += check_schema(capture.get("body"), contract["body"])
    findings += check_response(capture.get("response"), contract.get("max_latency_ms"))
    return sorted(findings, key=lambda f: PRIORITY.get(f.kind, 9))
