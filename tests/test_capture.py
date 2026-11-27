import json
import threading
import urllib.request

from webhook_doctor.capture import REDACTED, build_capture, make_server, raw_body, redact_headers


def test_redacts_sensitive_headers_case_insensitively():
    safe, present = redact_headers({"authorization": "Bearer abc", "X-API-KEY": "k", "Cookie": "s=1", "X-Other": "keep"})
    assert safe["authorization"] == REDACTED
    assert safe["X-API-KEY"] == REDACTED
    assert safe["Cookie"] == REDACTED
    assert safe["X-Other"] == "keep"
    assert present == {"authorization": True, "x-api-key": True, "cookie": True}


def test_records_missing_auth_headers():
    _, present = redact_headers({"Content-Type": "application/json"})
    assert present == {"authorization": False, "x-api-key": False, "cookie": False}


def test_build_capture_parses_json_and_query():
    cap = build_capture("POST", "/hook?a=1&a=2&b=", {"Content-Type": "application/json"}, b'{"x": 1}')
    assert cap["path"] == "/hook"
    assert cap["query"] == {"a": ["1", "2"], "b": [""]}
    assert cap["body"] == {"x": 1}
    assert cap["body_raw"] == '{"x": 1}'


def test_build_capture_keeps_non_json_and_binary_bodies():
    text = build_capture("POST", "/", {}, b"a=1&b=2")
    assert text["body"] is None and text["body_raw"] == "a=1&b=2"
    binary = build_capture("POST", "/", {}, b"\xff\xfe\x00")
    assert "body_raw" not in binary
    assert raw_body(binary) == b"\xff\xfe\x00"


def test_listener_saves_redacted_capture(tmp_path):
    server = make_server("127.0.0.1", 0, tmp_path, log=lambda _: None)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/webhook?src=test",
            data=b'{"id": "evt_1"}',
            headers={"Content-Type": "application/json", "Authorization": "Bearer super-secret"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
    finally:
        server.shutdown()
        server.server_close()
        thread.join()

    files = list(tmp_path.glob("*.json"))
    assert len(files) == 1
    text = files[0].read_text(encoding="utf-8")
    assert "super-secret" not in text
    cap = json.loads(text)
    assert cap["body"] == {"id": "evt_1"}
    assert cap["query"] == {"src": ["test"]}
    assert cap["auth_headers_present"]["authorization"] is True
