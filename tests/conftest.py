import json

import pytest

from webhook_doctor.differ import expected_signature

SECRET = "test-secret"


def make_capture(body, headers=None, response=None, sign=True):
    raw = json.dumps(body)
    hdrs = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    if sign:
        hdrs["X-Signature"] = "sha256=" + expected_signature(SECRET, raw.encode()).hex()
    hdrs.update(headers or {})
    capture = {"method": "POST", "path": "/hook", "query": {}, "headers": hdrs, "body": body, "body_raw": raw}
    if response is not None:
        capture["response"] = response
    return capture


@pytest.fixture
def contract():
    return {
        "name": "test.event",
        "headers": {"required": ["Content-Type"]},
        "signature": {"header": "X-Signature", "prefix": "sha256=", "encoding": "hex"},
        "max_latency_ms": 1000,
        "body": {
            "type": "object",
            "required": ["id", "amount", "customer"],
            "properties": {
                "id": {"type": "string"},
                "amount": {"type": "number"},
                "count": {"type": "integer"},
                "note": {"type": ["string", "null"]},
                "customer": {
                    "type": "object",
                    "required": ["email"],
                    "properties": {"email": {"type": "string"}},
                },
                "items": {"type": "array", "items": {"type": "object", "required": ["sku"]}},
            },
        },
    }


@pytest.fixture
def good_body():
    return {"id": "evt_1", "amount": 19.99, "count": 2, "note": None,
            "customer": {"email": "a@example.com"}, "items": [{"sku": "A"}]}
