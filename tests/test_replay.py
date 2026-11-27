import threading

import pytest

from webhook_doctor.capture import REDACTED, make_server
from webhook_doctor.replay import replay, request_headers, retry_delay

from .conftest import make_capture


def fake_sender(statuses, headers=None):
    calls = []

    def send(method, url, hdrs, body, timeout):
        calls.append({"method": method, "url": url, "headers": hdrs, "body": body, "timeout": timeout})
        status = statuses[min(len(calls) - 1, len(statuses) - 1)]
        error = "timed out after 1s" if status is None else None
        return {"status": status, "headers": headers or {}, "body": "", "latency_ms": 1.0, "error": error}

    return send, calls


def run(statuses, retries=3, headers=None, **kw):
    send, calls = fake_sender(statuses, headers)
    delays = []
    result = replay(make_capture({"id": 1}), "http://localhost:9/hook", retries=retries, backoff=0.5,
                    send=send, sleep=delays.append, **kw)
    return result, calls, delays


def test_retries_server_errors_with_exponential_backoff():
    result, calls, delays = run([500, 502, 200])
    assert [a["status"] for a in result["attempts"]] == [500, 502, 200]
    assert delays == [0.5, 1.0]
    assert calls[0]["body"] == b'{"id": 1}'


def test_gives_up_after_retries():
    result, calls, delays = run([503], retries=2)
    assert len(calls) == 3
    assert delays == [0.5, 1.0]
    assert result["attempts"][-1]["status"] == 503


def test_client_errors_are_not_retried():
    result, calls, delays = run([400])
    assert len(calls) == 1 and delays == []


def test_timeouts_are_retried():
    result, calls, _ = run([None, 200])
    assert [a["status"] for a in result["attempts"]] == [None, 200]


def test_429_honours_retry_after():
    _, _, delays = run([429, 200], headers={"retry-after": "2"})
    assert delays == [2.0]


def test_retry_delay_is_capped():
    assert retry_delay({"headers": {"Retry-After": "9999"}}, 0, 0.5) == 30.0
    assert retry_delay({"headers": {}}, 10, 1.0) == 30.0


def test_dry_run_sends_nothing():
    result, calls, _ = run([200], dry_run=True)
    assert calls == [] and result["attempts"] == []


def test_headers_drop_hop_by_hop_and_redacted_values_and_apply_overrides():
    cap = make_capture({}, headers={"Host": "x", "Authorization": REDACTED, "X-Keep": "1"})
    headers = request_headers(cap, {"authorization": "Bearer new"})
    assert "Host" not in headers and "Content-Length" not in headers
    assert headers["authorization"] == "Bearer new" and "Authorization" not in headers
    assert headers["X-Keep"] == "1"


def test_query_string_carried_to_target():
    cap = make_capture({})
    cap["query"] = {"a": ["1"]}
    result = replay(cap, "http://localhost:9/hook", dry_run=True)
    assert result["url"] == "http://localhost:9/hook?a=1"


@pytest.mark.parametrize("target", ["file:///etc/passwd", "ftp://host/x", "localhost:8000"])
def test_rejects_non_http_targets(target):
    with pytest.raises(ValueError):
        replay(make_capture({}), target, dry_run=True)


def test_real_http_replay_against_local_listener(tmp_path):
    server = make_server("127.0.0.1", 0, tmp_path, log=lambda _: None)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = replay(make_capture({"id": "evt_9"}), f"http://127.0.0.1:{server.server_port}/hook", retries=0)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    assert result["attempts"][0]["status"] == 200
    assert '"captured"' in result["attempts"][0]["body"]
    assert len(list(tmp_path.glob("*.json"))) == 1


def test_connection_refused_is_an_error_not_an_exception():
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    result = replay(make_capture({}), f"http://127.0.0.1:{port}/", retries=0, timeout=2)
    assert result["attempts"][0]["status"] is None and result["attempts"][0]["error"]
