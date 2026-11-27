"""Local webhook receiver that writes every request to a JSON capture file."""

import base64
import json
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

SENSITIVE_HEADERS = ("authorization", "x-api-key", "cookie")
REDACTED = "[REDACTED]"
MAX_BODY_BYTES = 10 * 1024 * 1024


def get_header(headers, name):
    """Case-insensitive header lookup on a plain dict."""
    name = name.lower()
    for key, value in headers.items():
        if key.lower() == name:
            return value
    return None


def redact_headers(headers):
    """Return (headers with credentials masked, {sensitive header: present?})."""
    safe = {k: REDACTED if k.lower() in SENSITIVE_HEADERS else v for k, v in headers.items()}
    present = {name: get_header(safe, name) is not None for name in SENSITIVE_HEADERS}
    return safe, present


def build_capture(method, target, headers, body):
    """Turn one HTTP request into a capture dict. `target` is the raw request path with query."""
    url = urlsplit(target)
    safe_headers, auth_present = redact_headers(headers)
    capture = {
        "id": uuid.uuid4().hex[:12],
        "captured_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "method": method,
        "path": url.path,
        "query": parse_qs(url.query, keep_blank_values=True),
        "headers": safe_headers,
        "auth_headers_present": auth_present,
        "body": None,
    }
    try:
        capture["body_raw"] = body.decode("utf-8")
    except UnicodeDecodeError:
        capture["body_base64"] = base64.b64encode(body).decode("ascii")
        return capture
    if body:
        try:
            capture["body"] = json.loads(capture["body_raw"])
        except json.JSONDecodeError:
            pass
    return capture


def raw_body(capture):
    """Exact request body bytes, as needed for signature checks and replay."""
    if "body_base64" in capture:
        return base64.b64decode(capture["body_base64"])
    if "body_raw" in capture:
        return capture["body_raw"].encode("utf-8")
    if capture.get("body") is not None:
        return json.dumps(capture["body"]).encode("utf-8")
    return b""


def load_capture(path):
    with open(path, encoding="utf-8") as f:
        capture = json.load(f)
    if not isinstance(capture, dict):
        raise ValueError(f"{path}: capture must be a JSON object")
    return capture


def save_capture(capture, save_dir):
    save_dir = Path(save_dir)
    save_dir.mkdir(parents=True, exist_ok=True)
    path = save_dir / f"{time.strftime('%Y%m%dT%H%M%S')}_{capture['id']}.json"
    path.write_text(json.dumps(capture, indent=2) + "\n", encoding="utf-8")
    return path


def make_handler(save_dir, log=print):
    class CaptureHandler(BaseHTTPRequestHandler):
        def _capture(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._reply(400, {"error": "bad Content-Length"})
            if length < 0 or length > MAX_BODY_BYTES:
                return self._reply(413, {"error": "body too large"})
            # shortcut: chunked request bodies are not read, add a chunked reader if a sender needs it
            body = self.rfile.read(length) if length else b""
            capture = build_capture(self.command, self.path, dict(self.headers.items()), body)
            path = save_capture(capture, save_dir)
            log(f"{self.command} {capture['path']} -> {path}")
            self._reply(200, {"captured": path.name})

        def _reply(self, status, payload):
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _capture

        def log_message(self, format, *args):
            pass

    return CaptureHandler


def make_server(host, port, save_dir, log=print):
    return ThreadingHTTPServer((host, port), make_handler(save_dir, log))


def serve(host, port, save_dir):
    server = make_server(host, port, save_dir, log=lambda line: print(line, flush=True))
    print(f"Listening on http://{host}:{server.server_port}, saving to {save_dir} (Ctrl+C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
