"""Replay a captured request against a target with retries and exponential backoff."""

import http.client
import time
import urllib.error
import urllib.request
from urllib.parse import urlencode, urlsplit

from .capture import REDACTED, get_header, raw_body

HOP_BY_HOP = {
    "host", "content-length", "connection", "keep-alive", "transfer-encoding",
    "te", "trailer", "upgrade", "proxy-connection", "accept-encoding",
}
RETRY_STATUSES = {408, 429, 500, 502, 503, 504}
MAX_DELAY = 30.0
MAX_BODY_CHARS = 64 * 1024


def request_url(capture, target):
    """Target URL, carrying over the captured query string when the target has none."""
    if capture.get("query") and not urlsplit(target).query:
        return f"{target}?{urlencode(capture['query'], doseq=True)}"
    return target


def request_headers(capture, overrides=None):
    """Captured headers minus hop-by-hop and redacted ones, then `overrides` on top."""
    headers = {
        k: v for k, v in capture.get("headers", {}).items()
        if k.lower() not in HOP_BY_HOP and v != REDACTED
    }
    for key, value in (overrides or {}).items():
        headers = {k: v for k, v in headers.items() if k.lower() != key.lower()}
        headers[key] = value
    return headers


def send_http(method, url, headers, body, timeout):
    """One HTTP request. Never raises for network problems: returns them as `error`."""
    request = urllib.request.Request(url, data=body or None, headers=headers, method=method)
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            status, resp_headers, data = resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        with err:
            status, resp_headers, data = err.code, dict(err.headers.items()), err.read()
    except (urllib.error.URLError, OSError, http.client.HTTPException) as err:
        reason = getattr(err, "reason", err)
        timed_out = isinstance(err, TimeoutError) or isinstance(reason, TimeoutError)
        return {
            "status": None, "headers": {}, "body": "",
            "latency_ms": round((time.perf_counter() - start) * 1000, 1),
            "error": f"timed out after {timeout}s" if timed_out else str(reason),
        }
    return {
        "status": status,
        "headers": resp_headers,
        "body": data.decode("utf-8", "replace")[:MAX_BODY_CHARS],
        "latency_ms": round((time.perf_counter() - start) * 1000, 1),
        "error": None,
    }


def should_retry(response):
    return response["status"] is None or response["status"] in RETRY_STATUSES


def retry_delay(response, attempt, backoff):
    """Retry-After (seconds) when the receiver sends one, else backoff * 2^attempt. Capped."""
    retry_after = get_header(response.get("headers") or {}, "Retry-After")
    try:
        delay = float(retry_after)
    except (TypeError, ValueError):
        delay = backoff * 2 ** attempt
    return max(0.0, min(delay, MAX_DELAY))


def replay(capture, target, retries=3, backoff=0.5, timeout=10.0, headers=None,
           dry_run=False, send=send_http, sleep=time.sleep):
    if urlsplit(target).scheme not in ("http", "https"):
        raise ValueError(f"target must be an http(s) URL, got {target!r}")
    if retries < 0 or backoff < 0 or timeout <= 0:
        raise ValueError("retries and backoff must be >= 0 and timeout > 0")
    result = {
        "method": capture.get("method", "POST"),
        "url": request_url(capture, target),
        "headers": request_headers(capture, headers),
        "dry_run": dry_run,
        "attempts": [],
        "delays": [],
    }
    if dry_run:
        return result
    body = raw_body(capture)
    for attempt in range(retries + 1):
        response = send(result["method"], result["url"], result["headers"], body, timeout)
        result["attempts"].append(response)
        if not should_retry(response) or attempt == retries:
            break
        delay = retry_delay(response, attempt, backoff)
        result["delays"].append(delay)
        sleep(delay)
    return result
