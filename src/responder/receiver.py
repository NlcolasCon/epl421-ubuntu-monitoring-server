"""Drop-in Alertmanager receiver: JSONL logger + responder extension.

Only binds loopback. Runs without root privileges. Makes no mitigation changes.
"""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock

from responder import IncidentResponder, append_jsonl

DATA_DIR = Path(os.environ.get("EPL421_DATA_DIR", "/var/lib/epl421-responder"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
RESPONDER = IncidentResponder(DATA_DIR)
WRITE_LOCK = Lock()
MAX_BODY = 65536
MAX_ALERTS = 32

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            self._reply(200, "healthy\n")
        else:
            self.send_error(404)

    def _reply(self, status: int, message: str):
        body = message.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/alerts":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_BODY:
                self.send_error(413, "invalid webhook body length")
                return
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(body, dict):
                self.send_error(400, "expected JSON object")
                return
            alerts = body.get("alerts")
            if not isinstance(alerts, list) or len(alerts) > MAX_ALERTS:
                self.send_error(400, "invalid alerts array")
                return
            # Persist BEFORE acknowledging. Each alert is one JSON line.
            with WRITE_LOCK:
                for alert in alerts:
                    if (not isinstance(alert, dict)
                            or not isinstance(alert.get("labels", {}), dict)
                            or not isinstance(alert.get("annotations", {}), dict)):
                        self.send_error(400, "invalid alert entry")
                        return
                for alert in alerts:
                    event = {
                        "received_at": datetime.now(timezone.utc).isoformat(),
                        "status": alert.get("status"),
                        "labels": alert.get("labels", {}),
                        "annotations": alert.get("annotations", {}),
                        "startsAt": alert.get("startsAt"),
                        "endsAt": alert.get("endsAt"),
                        "fingerprint": alert.get("fingerprint"),
                    }
                    append_jsonl(DATA_DIR / "incidents.jsonl", event)
                    result = RESPONDER.submit(alert)
                    logging.info("Alert %s: %s", event["labels"].get("alertname", "?"), result)
            self._reply(200, "logged\n")
        except (ValueError, UnicodeError, json.JSONDecodeError):
            self.send_error(400, "invalid JSON")
        except OSError:
            logging.exception("Failed to write incident record")
            self.send_error(500, "storage unavailable")


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8085), Handler).serve_forever()
