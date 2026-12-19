#!/usr/bin/env bash
# =============================================================================
# EPL421 Systems Programming - Ubuntu Server Monitoring
# Complete setup on a fresh Ubuntu Server:
#   Prometheus + Node Exporter + Alertmanager + Grafana (provisioned)
#   + incident webhook / read-only responder / console / parse_alerts CLI
#   + bounded lab experiments + iperf3 test server script
#   + higher scheduling priority (Nice=-10) for the monitoring services
#
# ALL-IN-ONE EDITION: all source files are embedded below; no other files needed.
# Usage (from your normal Ubuntu account, NOT a root shell):
#   sudo bash setup_all_in_one.sh
#
# Safe to run again: it rewrites the configuration and restarts the services.
# The incident history in /var/lib/epl421-responder is kept.
# =============================================================================
set -euo pipefail

APP=/opt/epl421-alerts                 # responder, console, CLI, experiments
DATA=/var/lib/epl421-responder         # persistent JSONL incident history
LAB=/var/tmp/epl421-lab                # scratch space for disk experiments
PROM_DIR=/etc/prometheus
RULES_DIR=$PROM_DIR/rules
GRAFANA_DS_UID=prometheus-vm1          # data source uid used by the dashboards
GRAFANA_DASH_DIR=/var/lib/grafana/dashboards/epl421

log()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()   { printf '    \033[32mok\033[0m  %s\n' "$*"; }
warn() { printf '    \033[33m!!\033[0m  %s\n' "$*" >&2; }
die()  { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

# -----------------------------------------------------------------------------
# 0. Pre-flight checks
# -----------------------------------------------------------------------------
[[ $EUID == 0 && -n ${SUDO_USER:-} && ${SUDO_USER} != root ]] ||
  die 'Run from your normal Ubuntu login with: sudo bash setup_all_in_one.sh'
RUN_USER=$SUDO_USER
RUN_GROUP=$(id -gn "$RUN_USER")
[[ $RUN_USER =~ ^[a-z_][a-z0-9_-]*$ ]] || die "Unsafe username: $RUN_USER"
command -v systemctl >/dev/null || die 'systemd is required'
command -v apt-get >/dev/null || die 'apt-get is required (Ubuntu Server)'
if [[ -r /etc/os-release ]]; then
  # shellcheck source=/dev/null
  . /etc/os-release
  if [[ ${ID:-} != ubuntu ]]; then warn "Not Ubuntu (${PRETTY_NAME:-unknown}); continuing anyway"; fi
fi

# ---- Embedded project sources (all-in-one edition) ------------------------
# Every file below is written to a temporary directory and installed from
# there by the steps that follow; the directory is removed on exit.
SRC_DIR=$(mktemp -d /tmp/epl421-src.XXXXXX)
trap 'rm -rf -- "$SRC_DIR"' EXIT
mkdir -p "$SRC_DIR/responder/systemd" "$SRC_DIR/experiments" "$SRC_DIR/network" "$SRC_DIR/grafana"

# ----- src/responder/receiver.py
cat > "$SRC_DIR/responder/receiver.py" <<'EPL421_EMBEDDED_FILE_END'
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
EPL421_EMBEDDED_FILE_END

# ----- src/responder/responder.py
cat > "$SRC_DIR/responder/responder.py" <<'EPL421_EMBEDDED_FILE_END'
"""EPL421 alert triage. Only fixed, read-only diagnostics; never execute alert input.

The webhook process imports this module and calls IncidentResponder.submit().
Diagnostics run in one bounded background worker so the webhook can promptly return 200.
"""
from __future__ import annotations

import json
import logging
import os
import queue
import shutil
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DATA_DIR = Path(os.environ.get("EPL421_DATA_DIR", "/var/lib/epl421-responder"))
MAX_OUTPUT = 4500

# Each command is a literal argument array. No shell, no Python eval, and no
# user-controlled input is ever passed to a command.
COMMANDS: dict[str, list[list[str]]] = {
    "cpu": [
        ["uptime"],
        ["ps", "-eo", "pid,ppid,pgid,user,%cpu,%mem,comm", "--sort=-%cpu"],
    ],
    "memory": [
        ["free", "-m"],
        ["ps", "-eo", "pid,ppid,user,rss,%mem,comm", "--sort=-rss"],
    ],
    "disk": [
        ["df", "-h", "/"],
        ["df", "-i", "/"],
        ["journalctl", "--disk-usage"],
    ],
    "disk_read": [
        ["iostat", "-dx"],
        ["pidstat", "-d", "1", "1"],
    ],
    "disk_write": [
        ["iostat", "-dx"],
        ["pidstat", "-d", "1", "1"],
    ],
    "network_receive": [
        ["ip", "-s", "link"],
        ["ss", "-s"],
        ["ss", "-tan"],
    ],
    "network_transmit": [
        ["ip", "-s", "link"],
        ["ss", "-s"],
        ["ss", "-tan"],
    ],
    "availability": [
        ["systemctl", "is-active", "prometheus-node-exporter.service"],
        ["systemctl", "status", "prometheus-node-exporter.service", "--no-pager"],
    ],
}

RECOMMENDATIONS = {
    "cpu": "Inspect CPU process tree; stop only an approved nonessential service.",
    "memory": "Check memory-heavy processes and OOM events; stop an approved test service.",
    "disk": "Check growth and retention; reclaim only known test files or approved cache.",
    "disk_read": "Investigate per-process I/O; throttle or stop an approved disk reader.",
    "disk_write": "Investigate write-heavy processes; throttle or stop an approved disk writer.",
    "network_receive": "Inspect connections and logs. High traffic alone does not prove DoS.",
    "network_transmit": "Inspect socket owners and intended transfers; contain a verified bad process.",
    "availability": "Check scrape target/service status; restart exporter if appropriate.",
}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def append_jsonl(path: Path, obj: dict[str, Any]) -> None:
    # One writer thread per file, and append per line. Files are private to the
    # dedicated service account. Keep incident logs on persistent storage.
    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(obj, ensure_ascii=False) + "\n")


def _run_diagnostic(argv: list[str]) -> dict[str, Any]:
    if shutil.which(argv[0]) is None:
        return {"command": argv, "error": "utility unavailable (install sysstat, etc.)"}
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
        return {
            "command": argv,
            "exit_code": proc.returncode,
            "output": proc.stdout[:MAX_OUTPUT],
            "stderr": proc.stderr[:500],
            "truncated": len(proc.stdout) > MAX_OUTPUT,
        }
    except subprocess.TimeoutExpired:
        return {"command": argv, "error": "diagnostic timed out"}
    except OSError as exc:
        return {"command": argv, "error": str(exc)[:200]}


class IncidentResponder:
    def __init__(self, directory: Path = DATA_DIR):
        self.directory = directory
        self.directory.mkdir(parents=True, exist_ok=True)
        self.jobs: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=64)
        self.worker = threading.Thread(target=self._worker, daemon=True, name="epl421-diagnostics")
        self.worker.start()
        self.seen: set[tuple[str, str]] = set()
        self._lock = threading.Lock()

    def submit(self, alert: dict[str, Any]) -> str:
        """Schedule a snapshot for a new firing alert. Returns reason/status.

        Alerts may be repeated by Alertmanager. We avoid duplicate diagnostics
        for the same fingerprint/startsAt within a single receiver process.
        """
        if alert.get("status") != "firing":
            return "resolved: no diagnostics required"
        labels = alert.get("labels") or {}
        if not isinstance(labels, dict):
            return "invalid labels"
        category = labels.get("category")
        if category not in COMMANDS:
            return "category not configured"
        key = (str(alert.get("fingerprint") or labels.get("alertname", "")),
               str(alert.get("startsAt", "")))
        with self._lock:
            if key in self.seen:
                return "already investigated this firing episode"
            try:
                self.jobs.put_nowait({
                    "fingerprint": key[0],
                    "startsAt": key[1],
                    "alertname": str(labels.get("alertname", ""))[:100],
                    "instance": str(labels.get("instance", ""))[:100],
                    "severity": str(labels.get("severity", ""))[:50],
                    "category": category,
                })
            except queue.Full:
                return "diagnostic queue full: alert still logged"
            self.seen.add(key)
            return "diagnostic queued"

    def _worker(self) -> None:
        while True:
            event = self.jobs.get()
            try:
                category = event["category"]
                snapshot = {
                    "timestamp": utcnow(),
                    **event,
                    "recommendation": RECOMMENDATIONS[category],
                    "diagnostics": [_run_diagnostic(c) for c in COMMANDS[category]],
                }
                append_jsonl(self.directory / "diagnostics.jsonl", snapshot)
            except Exception:
                logging.exception("Could not record diagnostic snapshot")
            finally:
                self.jobs.task_done()
EPL421_EMBEDDED_FILE_END

# ----- src/responder/alertlog.py
cat > "$SRC_DIR/responder/alertlog.py" <<'EPL421_EMBEDDED_FILE_END'
"""Read-only parsing of the EPL421 responder JSONL logs.

Shared by the web console (respondctl_web.py) and the CLI (parse_alerts.py).
It never writes files and never runs commands.

Data model
----------
incidents.jsonl   one line per webhook notification (firing, repeated firing, resolved)
diagnostics.jsonl one line per diagnostic snapshot taken by responder.py

An *incident* is one firing episode, identified exactly like receiver.py and
responder.py do it: (fingerprint or alertname, startsAt). Repeated notifications
for the same episode are folded into one incident; the newest line decides its
current status (firing -> resolved).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

DATA_DIR = Path(os.environ.get("EPL421_DATA_DIR", "/var/lib/epl421-responder"))
INCIDENTS_FILE = "incidents.jsonl"
DIAGNOSTICS_FILE = "diagnostics.jsonl"
CLEARED_FILE = "cleared.jsonl"     # incidents hidden with "Clear resolved"
MAX_BYTES = 8_000_000  # read at most the newest ~8 MB of each log
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
STATUSES = ("firing", "resolved")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------- IO

def read_jsonl(path: Path, max_bytes: int = MAX_BYTES) -> list[dict[str, Any]]:
    """JSON objects from a JSONL file; malformed lines are skipped.

    A missing file gives []. PermissionError is left to the caller so it can
    explain that the logs are private to the service account.
    """
    try:
        fh = path.open("rb")
    except FileNotFoundError:
        return []
    records: list[dict[str, Any]] = []
    with fh:
        size = fh.seek(0, os.SEEK_END)
        fh.seek(max(0, size - max_bytes))
        if size > max_bytes:
            fh.readline()  # skip the partial first line
        for line in fh:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except (ValueError, UnicodeError):
                continue
            if isinstance(obj, dict):
                records.append(obj)
    return records


# ------------------------------------------------------------------------ time

_FRACTION = re.compile(r"\.(\d+)")
_DURATION = re.compile(r"^(\d+)\s*([smhdw])$", re.IGNORECASE)
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_ts(value: Any) -> Optional[datetime]:
    """Parse Python isoformat and Alertmanager RFC3339 (nanoseconds, 'Z')."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text[-1] in "Zz":
        text = text[:-1] + "+00:00"
    # Python 3.10 only accepts 3 or 6 fractional digits.
    text = _FRACTION.sub(lambda m: "." + (m.group(1) + "000000")[:6], text, count=1)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    if dt.year < 1971:  # Alertmanager uses 0001-01-01 for "no end time"
        return None
    return dt


def parse_since(text: Optional[str], now: Optional[datetime] = None) -> Optional[datetime]:
    """'30m', '6h', '2d', '1w', an ISO date/time (UTC if no offset), or 'all'."""
    if text is None or not text.strip() or text.strip().lower() == "all":
        return None
    text = text.strip()
    match = _DURATION.match(text)
    if match:
        seconds = int(match.group(1)) * _UNITS[match.group(2).lower()]
        return (now or utcnow()) - timedelta(seconds=seconds)
    dt = parse_ts(text)
    if dt is None:
        raise ValueError(f"invalid time {text!r}: use e.g. 30m, 6h, 2d, 1w or 2026-11-13T10:00")
    return dt


def fmt_duration(seconds: Optional[float]) -> str:
    if seconds is None:
        return "?"
    s = max(0, int(seconds))
    if s < 60:
        return f"{s}s"
    m, s = divmod(s, 60)
    if m < 60:
        return f"{m}m {s:02d}s"
    h, m = divmod(m, 60)
    if h < 24:
        return f"{h}h {m:02d}m"
    d, h = divmod(h, 24)
    return f"{d}d {h:02d}h"


def fmt_time(dt: Optional[datetime], local: bool = False) -> str:
    if dt is None:
        return "—"
    if local:
        return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# -------------------------------------------------------------------- records

def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _s(value: Any) -> str:
    return "" if value is None else str(value)


def episode_key(event: dict[str, Any]) -> tuple[str, str]:
    """Same key as receiver.py / responder.py use for one firing episode."""
    labels = _dict(event.get("labels"))
    return (str(event.get("fingerprint") or labels.get("alertname", "")),
            str(event.get("startsAt", "")))


def short_id(key: tuple[str, str]) -> str:
    return hashlib.sha256("|".join(key).encode("utf-8")).hexdigest()[:8]


def normalize_diagnostic(diag: dict[str, Any]) -> dict[str, Any]:
    key = (str(diag.get("fingerprint", "")), str(diag.get("startsAt", "")))
    commands = []
    for item in diag.get("diagnostics") or []:
        if not isinstance(item, dict):
            continue
        argv = item.get("command")
        commands.append({
            "command": " ".join(map(str, argv)) if isinstance(argv, list) else _s(argv),
            "exit_code": item.get("exit_code"),
            "output": _s(item.get("output")).rstrip("\n"),
            "stderr": _s(item.get("stderr")).rstrip("\n"),
            "error": _s(item.get("error")),
            "truncated": bool(item.get("truncated")),
        })
    ts = parse_ts(diag.get("timestamp"))
    return {
        "key": key,
        "id": short_id(key),
        "alertname": _s(diag.get("alertname")) or "Unknown",
        "severity": _s(diag.get("severity")) or "unknown",
        "category": _s(diag.get("category")),
        "instance": _s(diag.get("instance")),
        "timestamp": ts,
        "recommendation": _s(diag.get("recommendation")),
        "commands": commands,
        "status": "unknown",  # filled in from the matching incident
        "_when": ts,
        "_text": json.dumps(diag, ensure_ascii=False, default=str).lower(),
    }


def load_cleared(data_dir: Path) -> set[tuple[str, str]]:
    """Episode keys hidden by "Clear resolved" (cleared.jsonl)."""
    keys = set()
    for rec in read_jsonl(data_dir / CLEARED_FILE):
        key = rec.get("key")
        if isinstance(key, list) and len(key) == 2:
            keys.add((str(key[0]), str(key[1])))
    return keys


def build_incidents(events: Iterable[dict[str, Any]],
                    diagnostics: Iterable[dict[str, Any]] = (),
                    raw: bool = False,
                    now: Optional[datetime] = None,
                    cleared: Iterable[tuple[str, str]] = ()) -> list[dict[str, Any]]:
    """Fold notification lines into incidents (newest activity first).

    raw=True keeps every notification line as its own entry.
    An incident counts as cleared only while it is resolved; if it fires
    again for the same episode it shows up again.
    """
    now = now or utcnow()
    cleared = set(cleared)
    diag_by_key = {(str(d.get("fingerprint", "")), str(d.get("startsAt", ""))): d
                   for d in diagnostics}
    grouped: dict[Any, dict[str, Any]] = {}
    for index, event in enumerate(events):
        key = episode_key(event)
        slot = (key, index) if raw else key
        received = parse_ts(event.get("received_at"))
        inc = grouped.get(slot)
        if inc is None:
            inc = grouped[slot] = {"key": key, "id": short_id(key),
                                   "notifications": 0, "first_received": received}
        inc["notifications"] += 1
        inc["last_received"] = received
        inc["status"] = _s(event.get("status")).lower() or "unknown"
        inc["labels"] = _dict(event.get("labels"))
        inc["annotations"] = _dict(event.get("annotations"))
        inc["startsAt"] = event.get("startsAt")
        inc["endsAt"] = event.get("endsAt")
        inc["fingerprint"] = event.get("fingerprint")
        inc["manual"] = event.get("source") == "manual"

    incidents = []
    for inc in grouped.values():
        labels, ann = inc["labels"], inc["annotations"]
        started = parse_ts(inc["startsAt"])
        ended = parse_ts(inc["endsAt"]) if inc["status"] == "resolved" else None
        if started and ended:
            duration: Optional[float] = (ended - started).total_seconds()
        elif started and inc["status"] == "firing":
            duration = (now - started).total_seconds()
        else:
            duration = None
        diag = diag_by_key.get(inc["key"])
        inc.update(
            alertname=_s(labels.get("alertname")) or "Unknown",
            severity=_s(labels.get("severity")).lower() or "unknown",
            category=_s(labels.get("category")),
            instance=_s(labels.get("instance")),
            service=_s(labels.get("service")),
            summary=_s(ann.get("summary")),
            description=_s(ann.get("description")),
            started=started,
            ended=ended,
            duration=duration,
            diagnostic=normalize_diagnostic(diag) if diag else None,
            cleared=inc["status"] == "resolved" and inc["key"] in cleared,
            _when=inc["last_received"] or started,
            _text=json.dumps([labels, ann], ensure_ascii=False, default=str).lower(),
        )
        incidents.append(inc)
    incidents.sort(key=lambda r: r["_when"] or EPOCH, reverse=True)
    return incidents


def build_diagnostics(diagnostics: Iterable[dict[str, Any]],
                      incidents: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Diagnostic snapshots (newest first), tagged with their incident's status."""
    by_key = {inc["key"]: inc for inc in incidents}
    records = []
    for diag in diagnostics:
        rec = normalize_diagnostic(diag)
        inc = by_key.get(rec["key"])
        rec["cleared"] = False
        if inc is not None:
            rec["status"] = inc["status"]
            rec["cleared"] = inc["cleared"]
            rec["incident"] = inc
        records.append(rec)
    records.sort(key=lambda r: r["_when"] or EPOCH, reverse=True)
    return records


# -------------------------------------------------------------------- filters

def _one_of(value: str, wanted: Optional[str]) -> bool:
    """wanted may be comma-separated: 'critical,warning'. Case-insensitive."""
    if not wanted:
        return True
    options = {w.strip().lower() for w in wanted.split(",") if w.strip()}
    return not options or value.lower() in options


@dataclass
class Filters:
    status: Optional[str] = None      # firing / resolved (comma list allowed)
    severity: Optional[str] = None    # exact, comma list allowed
    category: Optional[str] = None    # exact, comma list allowed
    name: Optional[str] = None        # alertname substring
    instance: Optional[str] = None    # instance substring
    search: Optional[str] = None      # free text in labels/annotations/diagnostics
    since: Optional[datetime] = None  # last activity at or after
    until: Optional[datetime] = None  # last activity at or before
    id: Optional[str] = None          # short id prefix
    include_cleared: bool = True      # False hides incidents cleared via the console

    def matches(self, rec: dict[str, Any]) -> bool:
        if not self.include_cleared and rec.get("cleared"):
            return False
        if not _one_of(rec.get("status", ""), self.status):
            return False
        if not _one_of(rec.get("severity", ""), self.severity):
            return False
        if not _one_of(rec.get("category", ""), self.category):
            return False
        if self.name and self.name.lower() not in rec.get("alertname", "").lower():
            return False
        if self.instance and self.instance.lower() not in rec.get("instance", "").lower():
            return False
        if self.id and not rec.get("id", "").startswith(self.id.lower()):
            return False
        if self.search and self.search.lower() not in rec.get("_text", ""):
            return False
        when = rec.get("_when")
        if self.since and (when is None or when < self.since):
            return False
        if self.until and (when is None or when > self.until):
            return False
        return True

    def describe(self) -> str:
        parts = []
        for field in ("status", "severity", "category", "name", "instance", "search", "id"):
            value = getattr(self, field)
            if value:
                parts.append(f"{field}={value}")
        if self.since:
            parts.append(f"since={fmt_time(self.since)}")
        if self.until:
            parts.append(f"until={fmt_time(self.until)}")
        return " ".join(parts)


def facets(records: Iterable[dict[str, Any]], field: str) -> list[str]:
    return sorted({str(r.get(field)) for r in records if r.get(field)})


def to_jsonable(value: Any) -> Any:
    """Drop private '_' keys and the back-reference, convert datetimes."""
    if isinstance(value, dict):
        return {k: to_jsonable(v) for k, v in value.items()
                if not k.startswith("_") and k != "incident"}
    if isinstance(value, (list, tuple)):
        return [to_jsonable(v) for v in value]
    if isinstance(value, datetime):
        return value.isoformat()
    return value
EPL421_EMBEDDED_FILE_END

# ----- src/responder/respondctl_web.py
cat > "$SRC_DIR/responder/respondctl_web.py" <<'EPL421_EMBEDDED_FILE_END'
#!/usr/bin/env python3
"""EPL421 incident console - localhost-only JSONL viewer with two log actions.

* Resolve (per firing incident): appends a "resolved" line marked
  "source": "manual" to incidents.jsonl. It does not touch Prometheus or
  Alertmanager; if the alert is really still firing, Alertmanager's next
  repeat notification turns the incident back to firing.
* Clear resolved: records every currently resolved incident in cleared.jsonl
  so the console (and parse_alerts) hide it. incidents.jsonl is never edited.

No shell commands, no sudo. POSTs need the per-process CSRF token and a
same-origin request. Filters live in the query string, e.g.
  /?status=firing&severity=critical&since=6h&q=disk&refresh=30
"""
from __future__ import annotations

import html
import json
import os
import secrets
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import alertlog as al  # noqa: E402

BIND = "127.0.0.1"
PORT = 8086
DATA = al.DATA_DIR
TOKEN = secrets.token_urlsafe(32)
WRITE_LOCK = threading.Lock()
MAX_FORM = 4096

SINCE_CHOICES = [("all", "Any time"), ("15m", "Last 15 min"), ("1h", "Last hour"),
                 ("6h", "Last 6 hours"), ("24h", "Last 24 hours"), ("7d", "Last 7 days")]
LIMIT_CHOICES = ["25", "50", "100", "250"]
REFRESH_CHOICES = [("0", "Off"), ("15", "15 s"), ("30", "30 s"), ("60", "60 s")]
DEFAULTS = {"status": "", "severity": "", "category": "", "q": "",
            "since": "all", "limit": "50", "refresh": "0", "cleared": ""}
KNOWN_STATUS = {"firing", "resolved"}
KNOWN_SEVERITY = {"critical", "warning", "info"}
NOTICES = {
    "resolved": "Incident marked resolved. If the alert is still active, the next Alertmanager notification will set it back to firing.",
    "notfiring": "That incident is no longer firing; nothing changed.",
    "cleared": "{n} resolved incident(s) cleared from view. They remain in incidents.jsonl.",
    "nothing": "There were no resolved incidents to clear.",
    "expired": "The page was out of date (the console restarted). Reload and try again.",
    "failed": "Could not write to the log; check the console service logs.",
}

CSS = """
:root{color-scheme:dark;--bg:#0b111a;--card:#151e2b;--line:#2b3949;--muted:#a7b5c6;--blue:#70b7ff;
--red:#ff8b95;--amber:#ffd08c;--green:#7cd2ad}
*{box-sizing:border-box}body{background:var(--bg);color:#eaf1f7;font:14px system-ui,Segoe UI,sans-serif;margin:0;line-height:1.5}
main{max-width:1160px;margin:auto;padding:32px 22px}h1{font-size:28px;margin:0}h2{font-size:17px;margin:22px 0 10px}
a{color:var(--blue);text-decoration:none}p,small,.muted{color:var(--muted)}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0}
.stat,.incident,.filters{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px}
.stat{display:block;color:inherit}.stat:hover{border-color:#46586e}.stat b{display:block;font-size:30px}.stat span{color:var(--muted);font-size:12px}
.stat.red b{color:var(--red)}.stat.amber b{color:var(--amber)}.stat.green b{color:var(--green)}
.filters form{display:flex;flex-wrap:wrap;gap:10px;align-items:end}
label{display:flex;flex-direction:column;font-size:12px;color:var(--muted);gap:4px}
label.check{flex-direction:row;align-items:center;gap:6px;padding-bottom:8px}
select,input{background:#0b1320;color:#eaf1f7;border:1px solid var(--line);border-radius:7px;padding:7px 9px;font:inherit}
input[type=search]{min-width:200px}
button,.btn{border:1px solid #3a607c;border-radius:8px;background:#1d3b52;color:#fff;padding:7px 12px;cursor:pointer;font:inherit}
button:hover,.btn:hover{background:#245475}
button.danger{border-color:#7c3a46;background:#52202a}button.danger:hover{background:#6e2a37}
button.resolve{border-color:#2f6b55;background:#1b4537}button.resolve:hover{background:#245c49}
.notice{padding:12px;border-radius:8px;background:#123c37;margin:12px 0}
.tabs{display:flex;gap:6px;margin:16px 0 10px;flex-wrap:wrap}
.tab{padding:6px 12px;border-radius:50px;border:1px solid var(--line);color:var(--muted)}
.tab.on{background:#1d3b52;border-color:#3a607c;color:#fff}
.stack{display:grid;gap:12px}.incident{border-left:4px solid var(--line)}
.incident.st-firing{border-left-color:var(--red)}.incident.st-resolved{border-left-color:var(--green)}
.incident.cleared{opacity:.6}
.incident h3{margin:4px 0 2px;font-size:18px}.top{display:flex;justify-content:space-between;gap:15px;flex-wrap:wrap}
.right{display:flex;flex-direction:column;align-items:flex-end;gap:8px}
.chips{display:flex;gap:7px;flex-wrap:wrap}.chip{border-radius:50px;padding:2px 10px;border:1px solid #46586e;font-size:12px}
.chip.st-firing,.chip.sev-critical{color:var(--red);border-color:var(--red)}
.chip.st-resolved{color:var(--green);border-color:var(--green)}.chip.sev-warning{color:var(--amber);border-color:var(--amber)}
.meta{font-size:12px;color:var(--muted)}.meta span+span:before{content:" · "}
details{margin-top:10px}summary{color:var(--blue);cursor:pointer}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#0b1320;padding:12px;border-radius:8px;max-height:300px;overflow:auto;margin:6px 0 12px}
code{font-family:ui-monospace,Consolas,monospace}.ok{color:var(--green)}.bad{color:var(--red)}.warn{color:var(--amber)}
table{border-collapse:collapse;font-size:12px;margin-top:6px}td{padding:3px 12px 3px 0;vertical-align:top}td:first-child{color:var(--muted)}
.empty{text-align:center;color:var(--muted);padding:30px}
@media(max-width:650px){.stats{grid-template-columns:repeat(2,1fr)}main{padding:18px 12px}}
"""


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


# ------------------------------------------------------------------ params

def read_params(raw: dict[str, str]) -> dict[str, str]:
    params = dict(DEFAULTS)
    if raw.get("status") in KNOWN_STATUS:
        params["status"] = raw["status"]
    params["severity"] = raw.get("severity", "")[:40]
    params["category"] = raw.get("category", "")[:40]
    params["q"] = raw.get("q", "")[:100]
    if raw.get("since") in dict(SINCE_CHOICES):
        params["since"] = raw["since"]
    if raw.get("limit") in LIMIT_CHOICES:
        params["limit"] = raw["limit"]
    if raw.get("refresh") in dict(REFRESH_CHOICES):
        params["refresh"] = raw["refresh"]
    if raw.get("cleared") == "1":
        params["cleared"] = "1"
    return params


def query_dict(query: str) -> dict[str, str]:
    return {k: v[0].strip() for k, v in parse_qs(query).items() if v}


def url(params: dict[str, str], **changes: str) -> str:
    merged = {**params, **changes}
    query = {k: v for k, v in merged.items() if v and v != DEFAULTS.get(k)}
    return "/?" + urlencode(query) if query else "/"


def options(choices, current: str) -> str:
    return "".join(f'<option value="{esc(v)}"{" selected" if v == current else ""}>{esc(label)}</option>'
                   for v, label in choices)


# -------------------------------------------------------------------- data

def load_incidents() -> list[dict]:
    return al.build_incidents(al.read_jsonl(DATA / al.INCIDENTS_FILE),
                              al.read_jsonl(DATA / al.DIAGNOSTICS_FILE),
                              cleared=al.load_cleared(DATA))


def append_line(filename: str, record: dict) -> None:
    """Append one JSON line in a single write (safe next to the receiver's appends)."""
    line = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
    fd = os.open(DATA / filename, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)


def resolve_incident(incident_id: str) -> str:
    with WRITE_LOCK:
        matches = [i for i in load_incidents() if i["id"] == incident_id and i["status"] == "firing"]
        if len(matches) != 1:
            return "notfiring"
        inc = matches[0]
        now = datetime.now(timezone.utc).isoformat()
        append_line(al.INCIDENTS_FILE, {
            "received_at": now,
            "status": "resolved",
            "labels": inc["labels"],
            "annotations": inc["annotations"],
            "startsAt": inc["startsAt"],
            "endsAt": now,
            "fingerprint": inc["fingerprint"],
            "source": "manual",
        })
    return "resolved"


def clear_resolved() -> tuple[str, int]:
    with WRITE_LOCK:
        targets = [i for i in load_incidents() if i["status"] == "resolved" and not i["cleared"]]
        now = datetime.now(timezone.utc).isoformat()
        for inc in targets:
            append_line(al.CLEARED_FILE, {"cleared_at": now, "key": list(inc["key"]),
                                          "id": inc["id"], "alertname": inc["alertname"]})
    return ("cleared", len(targets)) if targets else ("nothing", 0)


# ------------------------------------------------------------------ render

def hidden_fields(params: dict[str, str]) -> str:
    fields = {"csrf": TOKEN, "back": url(params)}
    return "".join(f'<input type="hidden" name="{esc(k)}" value="{esc(v)}">' for k, v in fields.items())


def card(inc: dict, params: dict[str, str]) -> str:
    status = inc["status"] if inc["status"] in KNOWN_STATUS else "other"
    sev = inc["severity"] if inc["severity"] in KNOWN_SEVERITY else "other"
    chips = (f'<span class="chip st-{status}">{esc(inc["status"])}</span>'
             f'<span class="chip sev-{sev}">{esc(inc["severity"])}</span>')
    if inc["category"]:
        chips += f'<span class="chip">{esc(inc["category"])}</span>'
    if inc["manual"]:
        chips += '<span class="chip">resolved manually</span>'
    if inc["cleared"]:
        chips += '<span class="chip">cleared</span>'

    meta = [f"started {al.fmt_time(inc['started'])}"]
    if inc["status"] == "resolved":
        meta += [f"resolved {al.fmt_time(inc['ended'])}", f"lasted {al.fmt_duration(inc['duration'])}"]
    elif inc["status"] == "firing" and inc["duration"] is not None:
        meta.append(f"active {al.fmt_duration(inc['duration'])}")
    if inc["notifications"] > 1:
        meta.append(f"{inc['notifications']} notifications")
    where = " · ".join(x for x in (inc["service"], inc["instance"]) if x)

    body = ""
    if inc["summary"]:
        body += f"<p>{esc(inc['summary'])}</p>"
    if inc["description"] and inc["description"] != inc["summary"]:
        body += f'<p class="muted">{esc(inc["description"])}</p>'

    rows = "".join(f"<tr><td>label</td><td><code>{esc(k)}</code></td><td>{esc(v)}</td></tr>"
                   for k, v in sorted(inc["labels"].items()))
    rows += "".join(f"<tr><td>annotation</td><td><code>{esc(k)}</code></td><td>{esc(v)}</td></tr>"
                    for k, v in sorted(inc["annotations"].items()))
    body += f"<details><summary>Labels &amp; annotations</summary><table>{rows}</table></details>"

    diag = inc["diagnostic"]
    if diag:
        parts = []
        if diag["recommendation"]:
            parts.append(f"<p><b>Recommendation:</b> {esc(diag['recommendation'])}</p>")
        for cmd in diag["commands"]:
            if cmd["error"]:
                tag = f'<span class="bad">error: {esc(cmd["error"])}</span>'
            elif cmd["exit_code"] not in (0, None):
                tag = f'<span class="warn">exit {esc(cmd["exit_code"])}</span>'
            else:
                tag = '<span class="ok">ok</span>'
            text = cmd["output"] + ("\n" + cmd["stderr"] if cmd["stderr"] else "")
            parts.append(f"<div><code>$ {esc(cmd['command'])}</code> {tag}</div>"
                         + (f"<pre>{esc(text)}</pre>" if text.strip() else ""))
        body += (f"<details><summary>Diagnostics · {len(diag['commands'])} commands · captured "
                 f"{esc(al.fmt_time(diag['timestamp']))}</summary>{''.join(parts)}</details>")
    else:
        body += '<p class="muted"><small>No diagnostic recorded for this episode.</small></p>'

    button = ""
    if inc["status"] == "firing":
        button = (f'<form method="post" action="/resolve">{hidden_fields(params)}'
                  f'<input type="hidden" name="id" value="{esc(inc["id"])}">'
                  f'<button class="resolve" type="submit" title="Append a manual resolved entry to the log">'
                  f'Resolve</button></form>')

    classes = f"incident st-{status}" + (" cleared" if inc["cleared"] else "")
    return (f'<article class="{classes}"><div class="top"><div>'
            f'<div class="chips">{chips}</div><h3>{esc(inc["alertname"])}</h3>'
            f'<div class="meta">{"".join(f"<span>{esc(m)}</span>" for m in ([where] if where else []) + meta)}</div>'
            f'</div><div class="right"><small><code>{esc(inc["id"])}</code></small>{button}</div></div>'
            f'{body}</article>')


def render(params: dict[str, str], notice: str = "") -> bytes:
    incidents = load_incidents()
    visible = [i for i in incidents if params["cleared"] or not i["cleared"]]
    base = al.Filters(severity=params["severity"] or None, category=params["category"] or None,
                      search=params["q"] or None, since=al.parse_since(params["since"]))
    pool = [i for i in visible if base.matches(i)]            # everything but status
    matched = [i for i in pool if not params["status"] or i["status"] == params["status"]]
    shown = matched[:int(params["limit"])]

    firing = [i for i in incidents if i["status"] == "firing"]
    resolved_open = [i for i in incidents if i["status"] == "resolved" and not i["cleared"]]
    stats = [
        ("red", "Firing now", len(firing), url(DEFAULTS, status="firing")),
        ("red", "Critical firing", sum(i["severity"] == "critical" for i in firing),
         url(DEFAULTS, status="firing", severity="critical")),
        ("amber", "Warning firing", sum(i["severity"] == "warning" for i in firing),
         url(DEFAULTS, status="firing", severity="warning")),
        ("green", "Resolved (not cleared)", len(resolved_open), url(DEFAULTS, status="resolved")),
    ]
    stats_html = "".join(f'<a class="stat {cls}" href="{esc(link)}"><span>{esc(name)}</span><b>{n}</b></a>'
                         for cls, name, n, link in stats)

    tabs = [("", "All", len(pool)),
            ("firing", "Firing", sum(i["status"] == "firing" for i in pool)),
            ("resolved", "Resolved", sum(i["status"] == "resolved" for i in pool))]
    tabs_html = "".join(f'<a class="tab{" on" if params["status"] == v else ""}" '
                        f'href="{esc(url(params, status=v))}">{esc(label)} ({n})</a>'
                        for v, label, n in tabs)

    def facet_options(field: str) -> str:
        values = al.facets(incidents, field)
        if params[field] and params[field] not in values:
            values.append(params[field])
        return options([("", "Any")] + [(v, v) for v in values], params[field])

    # "Clear resolved" sits next to Apply/Reset but belongs to its own POST form
    # (form="clear-form"), so the CSRF token never ends up in a GET URL.
    form = f"""<form id="clear-form" method="post" action="/clear-resolved">{hidden_fields(params)}</form>
<div class="filters"><form method="get" action="/">
<input type="hidden" name="status" value="{esc(params['status'])}">
<label>Severity<select name="severity">{facet_options('severity')}</select></label>
<label>Category<select name="category">{facet_options('category')}</select></label>
<label>Time<select name="since">{options(SINCE_CHOICES, params['since'])}</select></label>
<label>Search<input type="search" name="q" value="{esc(params['q'])}" placeholder="alertname, instance, text…"></label>
<label>Show<select name="limit">{options([(v, v) for v in LIMIT_CHOICES], params['limit'])}</select></label>
<label>Auto-refresh<select name="refresh">{options(REFRESH_CHOICES, params['refresh'])}</select></label>
<label class="check"><input type="checkbox" name="cleared" value="1"{" checked" if params['cleared'] else ""}>Show cleared</label>
<button type="submit">Apply</button><a class="btn" href="/">Reset</a>
<button class="danger" type="submit" form="clear-form"
 title="Hide all {len(resolved_open)} resolved incidents (kept in incidents.jsonl)">Clear resolved ({len(resolved_open)})</button>
</form></div>"""

    cards = "".join(card(i, params) for i in shown) or '<div class="incident empty">No incidents match these filters.</div>'
    more = (f'<p><small>Showing {len(shown)} of {len(matched)} — raise “Show” or narrow the filters.</small></p>'
            if len(matched) > len(shown) else "")
    refresh = (f'<meta http-equiv="refresh" content="{esc(params["refresh"])}">'
               if params["refresh"] != "0" and not notice else "")
    notice_html = f'<div class="notice">{esc(notice)}</div>' if notice else ""
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    return f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">{refresh}
<title>EPL421 Incidents</title><style>{CSS}</style></head><body><main>
<header><h1>Incidents</h1><p>EPL421 · Prometheus → Alertmanager → webhook → diagnostics</p></header>
{notice_html}<div class="stats">{stats_html}</div>{form}<div class="tabs">{tabs_html}</div>
<div class="stack">{cards}</div>{more}
<p><small>Data: {esc(DATA)} · times in UTC · generated {generated} ·
same data in a terminal: <code>parse_alerts all</code></small></p>
</main></body></html>""".encode("utf-8")


def error_page(message: str) -> bytes:
    return (f'<!doctype html><html><head><meta charset="utf-8"><title>EPL421 Incidents</title>'
            f'<style>{CSS}</style></head><body><main><h1>Incidents</h1>'
            f'<div class="incident">{esc(message)}</div></main></body></html>').encode("utf-8")


# ------------------------------------------------------------------ server

class Handler(BaseHTTPRequestHandler):
    server_version = "EPL421Console"

    def _send(self, status: int, body: bytes, ctype: str = "text/html; charset=utf-8",
              extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                         "base-uri 'none'; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _text(self, status: int, message: str) -> None:
        self._send(status, message.encode("utf-8"), "text/plain; charset=utf-8")

    def _redirect(self, back: str, msg: str, n: int = 0) -> None:
        # Rebuild the return URL from validated filter params only (no open redirect).
        params = read_params(query_dict(urlsplit(back).query)) if back.startswith("/") else dict(DEFAULTS)
        query = {k: v for k, v in params.items() if v and v != DEFAULTS.get(k)}
        query["msg"] = msg
        if n:
            query["n"] = str(n)
        self._send(303, b"", extra={"Location": "/?" + urlencode(query)})

    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        if parts.path == "/health":
            return self._text(200, "healthy\n")
        if parts.path != "/":
            return self._text(404, "not found\n")
        raw = query_dict(parts.query)
        notice = NOTICES.get(raw.get("msg", ""), "")
        if notice and "{n}" in notice:
            n = raw.get("n", "0")
            notice = notice.format(n=n if n.isdigit() else "0")
        try:
            self._send(200, render(read_params(raw), notice))
        except PermissionError as exc:
            self._send(500, error_page(f"Cannot read {exc.filename}: permission denied."))
        except OSError as exc:
            self._send(500, error_page(f"Cannot read the logs: {exc}"))

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        if path not in ("/resolve", "/clear-resolved"):
            return self._text(404, "not found\n")
        # No login: only same-origin browser posts from the local/tunnelled page.
        origin = self.headers.get("Origin")
        if origin and origin != "http://" + self.headers.get("Host", ""):
            return self._text(403, "invalid origin\n")
        try:
            length = int(self.headers.get("Content-Length", "0"))
            ctype = self.headers.get("Content-Type", "").split(";")[0].strip()
            if ctype != "application/x-www-form-urlencoded" or not 0 < length <= MAX_FORM:
                return self._text(400, "bad form\n")
            form = query_dict(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeError):
            return self._text(400, "bad form\n")
        back = form.get("back", "/")
        if not secrets.compare_digest(form.get("csrf", ""), TOKEN):
            return self._redirect(back, "expired")
        try:
            if path == "/resolve":
                incident_id = form.get("id", "")
                if not (len(incident_id) == 8 and all(c in "0123456789abcdef" for c in incident_id)):
                    return self._redirect(back, "notfiring")
                return self._redirect(back, resolve_incident(incident_id))
            msg, n = clear_resolved()
            return self._redirect(back, msg, n)
        except OSError as exc:
            self.log_error("write failed: %s", exc)
            return self._redirect(back, "failed")

    def _not_allowed(self) -> None:
        self._send(405, b"method not allowed\n", "text/plain; charset=utf-8", {"Allow": "GET, POST"})

    do_PUT = do_PATCH = do_DELETE = _not_allowed


if __name__ == "__main__":
    print(f"EPL421 console listening on {BIND}:{PORT}", flush=True)
    ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
EPL421_EMBEDDED_FILE_END

# ----- src/responder/parse_alerts.py
cat > "$SRC_DIR/responder/parse_alerts.py" <<'EPL421_EMBEDDED_FILE_END'
#!/usr/bin/env python3
"""parse_alerts - read-only terminal viewer for the EPL421 responder logs."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import alertlog as al  # noqa: E402

EXAMPLES = """\
examples:
  parse_alerts alerts                         latest 20 incidents (one per firing episode)
  parse_alerts alerts -s firing               only incidents that are still firing
  parse_alerts alerts --severity critical --since 6h
  parse_alerts alerts -c disk_read,disk_write -l 0
  parse_alerts diagnostics -c cpu --full      CPU snapshots with full command output
  parse_alerts all -s firing                  firing incidents with their diagnostics
  parse_alerts all --id 3f9a1c2e --full       one incident in full detail
  parse_alerts alerts --raw --since 1h        every webhook notification, ungrouped
  parse_alerts alerts -s resolved --show-cleared   include incidents cleared in the console
  parse_alerts alerts --json | jq .           machine-readable output
  parse_alerts all --color | less -R          page long output, keeping colours
"""

MODES = {
    "alerts": "alerts", "alert": "alerts", "incidents": "alerts",
    "diagnostics": "diagnostics", "diagnostic": "diagnostics", "diag": "diagnostics",
    "diags": "diagnostics",
    "all": "all",
}
SEVERITY_STYLE = {"critical": ("1", "31"), "warning": ("33",), "info": ("36",)}
STATUS_STYLE = {
    "firing": ("●", "FIRING", ("1", "31")),
    "resolved": ("✔", "RESOLVED", ("32",)),
}


class Paint:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def __call__(self, text: object, *codes: str) -> str:
        if not self.enabled or not codes:
            return str(text)
        return f"\033[{';'.join(codes)}m{text}\033[0m"


def show_incident(inc: dict, p: Paint, args: argparse.Namespace) -> None:
    icon, word, codes = STATUS_STYLE.get(inc["status"], ("?", inc["status"].upper(), ("35",)))
    sev = inc["severity"]
    print(p(f"{icon} {word:<9}", *codes) + " "
          + p(f"{sev:<9}", *SEVERITY_STYLE.get(sev, ())) + " "
          + p(inc["alertname"], "1") + "  " + p(f"[{inc['id']}]", "2"))
    pad = "   "
    where = " · ".join(x for x in (inc["category"], inc["service"], inc["instance"]) if x)
    if where:
        print(pad + p(where, "36"))
    times = [f"started {al.fmt_time(inc['started'], args.local)}"]
    if inc["status"] == "resolved":
        times.append(f"resolved {al.fmt_time(inc['ended'], args.local)}")
        times.append(f"lasted {al.fmt_duration(inc['duration'])}")
    elif inc["status"] == "firing" and inc["duration"] is not None:
        times.append(f"active {al.fmt_duration(inc['duration'])}")
    if inc["manual"]:
        times.append("resolved manually")
    if inc["cleared"]:
        times.append("cleared")
    if args.raw:
        times.append(f"received {al.fmt_time(inc['last_received'], args.local)}")
    elif inc["notifications"] > 1:
        times.append(f"{inc['notifications']} notifications")
    print(pad + p(" · ".join(times), "2"))
    if inc["summary"]:
        print(pad + inc["summary"])
    if inc["description"] and inc["description"] != inc["summary"]:
        print(pad + p(inc["description"], "2"))
    if args.verbose:
        for k, v in sorted(inc["labels"].items()):
            print(pad + p(f"label      {k} = ", "2") + str(v))
        for k, v in sorted(inc["annotations"].items()):
            print(pad + p(f"annotation {k} = ", "2") + str(v))


def show_diagnostic(diag: dict, p: Paint, args: argparse.Namespace, indent: str) -> None:
    print(indent + p("▸ diagnostics", "1", "34")
          + p(f" captured {al.fmt_time(diag['timestamp'], args.local)}", "2"))
    pad = indent + "  "
    if diag["recommendation"]:
        print(pad + p("recommendation: ", "1") + diag["recommendation"])
    for cmd in diag["commands"]:
        if cmd["error"]:
            tag = p(f"error: {cmd['error']}", "31")
        elif cmd["exit_code"] not in (0, None):
            tag = p(f"exit {cmd['exit_code']}", "33")
        else:
            tag = p("ok", "32")
        print(pad + p("$ " + cmd["command"], "1") + "  " + tag)
        if args.brief:
            continue
        text = cmd["output"] + ("\n" + cmd["stderr"] if cmd["stderr"] else "")
        lines = text.splitlines()
        shown = lines if args.full else lines[:args.lines]
        for line in shown:
            print(pad + "  " + line)
        hidden = len(lines) - len(shown)
        if hidden > 0:
            print(pad + "  " + p(f"… {hidden} more lines (use --full)", "2"))
        elif cmd["truncated"]:
            print(pad + "  " + p("(output was cut by the responder when captured)", "2"))


def show_diag_entry(diag: dict, p: Paint, args: argparse.Namespace) -> None:
    sev = diag["severity"]
    status_codes = STATUS_STYLE.get(diag["status"], (None, None, ("2",)))[2]
    where = " · ".join(x for x in (diag["category"], diag["instance"]) if x)
    print(p(diag["alertname"], "1") + "  " + p(sev, *SEVERITY_STYLE.get(sev, ()))
          + (p(" · ", "2") + p(where, "36") if where else "")
          + "  " + p(f"[{diag['id']}]", "2")
          + "  incident " + p(diag["status"], *status_codes))
    show_diagnostic(diag, p, args, indent="  ")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="parse_alerts",
        description="Read-only viewer for the EPL421 incident and diagnostic JSONL logs.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("what", nargs="?", default="alerts", metavar="{alerts,diagnostics,all}",
                    help="alerts = incidents; diagnostics = responder snapshots; "
                         "all = incidents with their diagnostics (default: alerts)")
    f = ap.add_argument_group("filters (combine freely; comma-separate to allow several values)")
    f.add_argument("-s", "--status", help="firing or resolved (latest state of the incident)")
    f.add_argument("--severity", help="e.g. critical, warning")
    f.add_argument("-c", "--category",
                   help="cpu, memory, disk, disk_read, disk_write, network_receive, "
                        "network_transmit, availability")
    f.add_argument("-n", "--name", help="alertname contains TEXT")
    f.add_argument("-i", "--instance", help="instance contains TEXT")
    f.add_argument("-q", "--search", help="free text in labels/annotations (and diagnostic output)")
    f.add_argument("--since", help="last activity since: 30m, 6h, 2d, 1w or a date/time (UTC)")
    f.add_argument("--until", help="last activity until (same format)")
    f.add_argument("--id", help="incident id or prefix, as shown in [brackets]")
    f.add_argument("--show-cleared", action="store_true",
                   help="include resolved incidents hidden with 'Clear resolved' in the console")
    o = ap.add_argument_group("output")
    o.add_argument("-l", "--limit", type=int, default=20, help="max entries, 0 = all (default 20)")
    o.add_argument("--reverse", action="store_true", help="oldest first")
    o.add_argument("--raw", action="store_true",
                   help="alerts/all: one entry per notification line instead of per episode")
    o.add_argument("--full", action="store_true", help="show complete diagnostic output")
    o.add_argument("--brief", action="store_true", help="diagnostics: commands only, no output")
    o.add_argument("--lines", type=int, default=12, metavar="N",
                   help="diagnostic output lines per command (default 12)")
    o.add_argument("-v", "--verbose", action="store_true", help="show all labels and annotations")
    o.add_argument("--json", action="store_true", help="print matching records as JSON lines")
    o.add_argument("--local", action="store_true", help="show local time instead of UTC")
    o.add_argument("--color", action="store_true", help="force colours (e.g. for less -R)")
    o.add_argument("--no-color", action="store_true", help="disable colours")
    o.add_argument("--dir", default=str(al.DATA_DIR),
                   help=f"log directory (default {al.DATA_DIR}, or $EPL421_DATA_DIR)")
    return ap


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    mode = MODES.get(args.what.lower())
    if mode is None:
        parser.error(f"unknown view {args.what!r}: choose alerts, diagnostics or all")
    if args.status:
        bad = {s.strip().lower() for s in args.status.split(",")} - {*al.STATUSES, "unknown", ""}
        if bad:
            parser.error(f"--status must be firing or resolved, not {', '.join(sorted(bad))}")
    try:
        since, until = al.parse_since(args.since), al.parse_since(args.until)
    except ValueError as exc:
        parser.error(str(exc))
    filters = al.Filters(status=args.status, severity=args.severity, category=args.category,
                         name=args.name, instance=args.instance, search=args.search,
                         since=since, until=until, id=args.id,
                         include_cleared=args.show_cleared)

    data = Path(args.dir)
    if not data.is_dir():
        print(f"parse_alerts: log directory {data} does not exist", file=sys.stderr)
        return 2
    try:
        events = al.read_jsonl(data / al.INCIDENTS_FILE)
        diags = al.read_jsonl(data / al.DIAGNOSTICS_FILE)
        cleared = al.load_cleared(data)
    except PermissionError as exc:
        print(f"parse_alerts: cannot read {exc.filename}: permission denied.\n"
              "  The logs are private to the account the services run as; "
              "run parse_alerts as that user or with sudo.", file=sys.stderr)
        return 2

    incidents = al.build_incidents(events, diags, cleared=cleared)
    if mode == "diagnostics":
        records = al.build_diagnostics(diags, incidents)
    elif args.raw:
        records = al.build_incidents(events, diags, raw=True, cleared=cleared)
    else:
        records = incidents

    matched = [r for r in records if filters.matches(r)]
    hidden = 0
    if not args.show_cleared:
        filters.include_cleared = True
        hidden = sum(1 for r in records if filters.matches(r)) - len(matched)
        filters.include_cleared = False
    shown = matched if args.limit <= 0 else matched[:args.limit]
    if args.reverse:
        shown = shown[::-1]

    if args.json:
        for rec in shown:
            print(json.dumps(al.to_jsonable(rec), ensure_ascii=False))
        return 0

    use_color = args.color or (not args.no_color and "NO_COLOR" not in os.environ
                               and sys.stdout.isatty())
    p = Paint(use_color)

    title = {"alerts": "Notifications" if args.raw else "Incidents",
             "diagnostics": "Diagnostics",
             "all": "Incidents + diagnostics"}[mode]
    counts = {s: sum(r["status"] == s for r in matched) for s in al.STATUSES}
    print(p(f"━━ {title}", "1") + p(f"  showing {len(shown)} of {len(matched)}", "2")
          + "  " + p(f"{counts['firing']} firing", "31") + p(" · ", "2")
          + p(f"{counts['resolved']} resolved", "32"))
    if filters.describe():
        print(p(f"   filters: {filters.describe()}", "2"))
    if hidden:
        print(p(f"   {hidden} cleared incident(s) hidden (--show-cleared to include)", "2"))
    print()
    if not shown:
        print(p("No matching records.", "2"))
        return 0

    for rec in shown:
        if mode == "diagnostics":
            show_diag_entry(rec, p, args)
        else:
            show_incident(rec, p, args)
            if mode == "all":
                if rec["diagnostic"]:
                    show_diagnostic(rec["diagnostic"], p, args, indent="   ")
                else:
                    print("   " + p("no diagnostic recorded for this episode", "2"))
        print()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:  # e.g. parse_alerts all | head
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
    except KeyboardInterrupt:
        sys.exit(130)
EPL421_EMBEDDED_FILE_END

# ----- src/responder/uninstall.sh
cat > "$SRC_DIR/responder/uninstall.sh" <<'EPL421_EMBEDDED_FILE_END'
#!/usr/bin/env bash
# Remove the EPL421 minimal responder. JSONL history is kept unless --delete-logs.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run with: sudo bash uninstall.sh [--delete-logs]' >&2; exit 1; }
DELETE_LOGS=0
[[ ${1:-} == --delete-logs ]] && DELETE_LOGS=1

if [[ -f /opt/epl421-alerts/experiments/stop-all.sh ]]; then
  bash /opt/epl421-alerts/experiments/stop-all.sh || true
fi
systemctl disable --now epl421-webhook.service epl421-console.service 2>/dev/null || true
rm -f /etc/systemd/system/epl421-webhook.service /etc/systemd/system/epl421-console.service
systemctl daemon-reload
rm -f /usr/local/bin/parse_alerts
rm -f /etc/sudoers.d/epl421-actions /usr/local/sbin/epl421-safe-action   # earlier version
rm -rf /opt/epl421-alerts /var/tmp/epl421-lab

if (( DELETE_LOGS )); then
  rm -rf /var/lib/epl421-responder
  echo 'Removed, including JSONL history.'
else
  echo 'Removed. JSONL history kept in /var/lib/epl421-responder.'
fi
EPL421_EMBEDDED_FILE_END

# ----- src/responder/systemd/epl421-webhook.service
cat > "$SRC_DIR/responder/systemd/epl421-webhook.service" <<'EPL421_EMBEDDED_FILE_END'
[Unit]
Description=EPL421 webhook and diagnostics
After=network.target
[Service]
Type=simple
User=@RUN_USER@
Group=@RUN_GROUP@
WorkingDirectory=/opt/epl421-alerts
Environment=EPL421_DATA_DIR=/var/lib/epl421-responder
ExecStart=/usr/bin/python3 /opt/epl421-alerts/receiver.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/epl421-responder
[Install]
WantedBy=multi-user.target
EPL421_EMBEDDED_FILE_END

# ----- src/responder/systemd/epl421-console.service
cat > "$SRC_DIR/responder/systemd/epl421-console.service" <<'EPL421_EMBEDDED_FILE_END'
[Unit]
Description=EPL421 localhost-only incident console
After=network.target epl421-webhook.service
Wants=epl421-webhook.service
[Service]
Type=simple
User=@RUN_USER@
Group=@RUN_GROUP@
WorkingDirectory=/opt/epl421-alerts
Environment=EPL421_DATA_DIR=/var/lib/epl421-responder
ExecStart=/usr/bin/python3 /opt/epl421-alerts/respondctl_web.py
Restart=on-failure
RestartSec=3
# No sudo. Writes only to the log directory (manual resolve, clear resolved).
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/epl421-responder
ProtectHome=true
PrivateTmp=true
[Install]
WantedBy=multi-user.target
EPL421_EMBEDDED_FILE_END

# ----- src/experiments/run.sh
cat > "$SRC_DIR/experiments/run.sh" <<'EPL421_EMBEDDED_FILE_END'
#!/usr/bin/env bash
# Run only on the disposable Ubuntu VM. Start controlled transient systemd units.
# Sized for the 4-vCPU / 4 GB VM.
set -euo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR=/var/tmp/epl421-lab
DURATION=${DURATION:-600}      # every test stops itself after 10 minutes
MEM_TARGET_PERCENT=70          # memory test aims for 70% of RAM in use
# Disk tests: total rate across all fio jobs, in bytes/s (decimal MB).
# 630 MB/s sits ~50 MB/s above the HighDisk* warning thresholds (~573-581 MB/s)
# and ~50 MB/s below the critical ones (~680-690 MB/s): warning only.
DISK_RATE=200000000
FIO_JOBS=4

usage() {
  cat <<'HELP'
Usage: sudo bash run.sh {cpu|memory|disk-space|disk-read|disk-write|exporter-down|fork}

Safeguards:
 - CPU, RAM, IO and process-count tests use named systemd units.
 - Tests stop automatically after 10 minutes (DURATION=30..600 to change);
   stop everything early with: sudo bash stop-all.sh
 - CPU test: 2 compute-only workers per core.
 - Memory test allocates up to 70% RAM in use, holds it without churning,
   cannot swap, and is the first thing the kernel kills.
 - Disk read/write tests: fio, 4 jobs, direct I/O, capped at 200 MB/s total,
   on lab files in /var/tmp/epl421-lab that are removed afterwards.
 - Disk-space test writes only /var/tmp/epl421-lab/diskfill.bin and cleans up.
 - Exporter-down restores the service after 50 seconds even if interrupted.
 - Do NOT run these on a real production server.
HELP
}

[[ $# == 1 ]] || { usage; exit 2; }
TEST=$1
[[ $DURATION =~ ^[0-9]+$ ]] && ((DURATION >= 30 && DURATION <= 600)) || { echo "DURATION must be 30..600 seconds" >&2; exit 2; }
(( EUID == 0 )) || { echo "Use sudo" >&2; exit 2; }
mkdir -p "$LAB_DIR"
chmod 700 "$LAB_DIR"

start_unit() {
  local unit=$1; shift
  # --collect makes transient units garbage-collectible when finished.
  if systemctl is-active --quiet "${unit}.service"; then
    echo "${unit}.service already running. Stop it before starting a new experiment." >&2
    exit 1
  fi
  systemd-run --unit="$unit" --collect --property="RuntimeMaxSec=$((DURATION+40))" "$@"
  echo "Started ${unit}.service. View via: journalctl -u ${unit}.service -f"
  echo "Containment: sudo systemctl stop ${unit}.service"
}

need_fio() {
  command -v fio >/dev/null || { echo "fio is not installed: sudo apt install fio" >&2; exit 1; }
}

need_free_space() {
  # fio uses FIO_JOBS x 256 MiB = 1 GiB of lab files; keep at least 1 GiB more free.
  local avail
  read -r _ _ avail < <(df -B1 --output=size,used,avail / | tail -n1)
  ((avail > 2147483648)) || { echo "Need >2 GiB free on / for this test" >&2; exit 1; }
}

case "$TEST" in
  cpu)
    CORES=$(nproc)
    WORKERS=$((CORES * 2))
    echo "Starting ${WORKERS} compute workers on ${CORES} cores."
    start_unit epl421-cpu-test \
      --property=TasksMax=96 \
      --property=MemoryMax=768M \
      /usr/bin/stress-ng --cpu "$WORKERS" --cpu-method matrixprod --cpu-load 100 \
        --timeout "${DURATION}s" --metrics-brief
    echo "Example: compilation / runaway calculations. Watch host:cpu_usage:percent"
    ;;
  fork)
    # Bounded fork pressure; NOT an unbounded fork bomb.
    start_unit epl421-fork-test \
      --property=TasksMax=48 \
      --property=MemoryMax=768M \
      /usr/bin/stress-ng --fork 4 --timeout "${DURATION}s" --metrics-brief
    echo "Controlled process-spawn storm. Cgroup TasksMax prevents uncontrolled forks."
    ;;
  memory)
    TOTAL_MB=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo)
    AVAIL_MB=$(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo)
    USED_MB=$((TOTAL_MB - AVAIL_MB))
    TARGET_MB=$((TOTAL_MB * MEM_TARGET_PERCENT / 100))
    ALLOC_MB=$((TARGET_MB - USED_MB))
    echo "Total ${TOTAL_MB} MiB, available ${AVAIL_MB} MiB, used ${USED_MB} MiB ($((USED_MB * 100 / TOTAL_MB))%)."
    ((ALLOC_MB >= 32)) || { echo "Already at or above ${MEM_TARGET_PERCENT}%; nothing to add" >&2; exit 1; }
    echo "Allocating ${ALLOC_MB} MiB to reach ~${MEM_TARGET_PERCENT}% (${TARGET_MB} MiB in use)."
    start_unit epl421-memory-test \
      --property=TasksMax=8 \
      --property="MemoryMax=$((ALLOC_MB + 64))M" \
      --property=MemorySwapMax=0 \
      --property=OOMScoreAdjust=1000 \
      /usr/bin/stress-ng --vm 1 --vm-bytes "${ALLOC_MB}M" --vm-keep --vm-hang 0 \
        --timeout "${DURATION}s" --metrics-brief
    echo "Example: memory leak / oversized cache. Watch host:memory_usage:percent"
    ;;
  disk-space)
    # Hold beyond the HighDiskUsage alert's 5-minute pending period.
    if ((DURATION < 360)); then
      echo "Disk-space test requires >=360s for HighDiskUsage (for: 5m). Setting DURATION=360."
      DURATION=360
    fi
    # Choose 82% by default. A target of 91% is an OPTIONAL, higher-risk
    # exercise on a disposable VM with a snapshot, never a production server.
    DISK_TARGET_PERCENT=${DISK_TARGET_PERCENT:-82}
    if [[ ! $DISK_TARGET_PERCENT =~ ^(82|91)$ ]]; then
      echo "DISK_TARGET_PERCENT must be 82 or 91" >&2; exit 2
    fi
    read -r SIZE USED AVAIL < <(df -B1 --output=size,used,avail / | tail -n1)
    TARGET=$((SIZE * DISK_TARGET_PERCENT / 100))
    BYTES=$((TARGET - USED))
    # Reserve >=6% of filesystem and at least 1 GiB. Lab-only, and only
    # on ext4 or another filesystem that supports fallocate.
    MIN_RESERVE=$((SIZE * 6 / 100))
    ((MIN_RESERVE < 1073741824)) && MIN_RESERVE=1073741824
    ((BYTES > 0)) || { echo "Already >= target; refusing to add data" >&2; exit 1; }
    ((AVAIL - BYTES >= MIN_RESERVE)) || {
      echo "Insufficient headroom: need at least ${MIN_RESERVE} bytes remaining" >&2
      exit 1
    }
    echo "Allocating $((BYTES / 1048576)) MiB for a ${DURATION}s hold (goal ~${DISK_TARGET_PERCENT}%)."
    start_unit epl421-disk-space-test \
      --property=TasksMax=48 \
      /bin/bash "$BASE_DIR/workloads.sh" disk-space "$LAB_DIR" "$DURATION" "$BYTES"
    echo "Watch host:disk_usage:percent. Stop unit or wait for cleanup."
    ;;
  disk-read|disk-write)
    need_fio; need_free_space
    echo "Target: $((DISK_RATE / 1000000)) MB/s total over ${FIO_JOBS} fio jobs (warning level)."
    start_unit "epl421-${TEST}-test" \
      --property=TasksMax=48 \
      /bin/bash "$BASE_DIR/workloads.sh" "$TEST" "$LAB_DIR" "$DURATION" "$DISK_RATE" "$FIO_JOBS"
    if [[ $TEST == disk-read ]]; then
      echo "Example: repeated bulk data scan. Watch host:disk_read:bytes_per_second"
    else
      echo "Example: persistent logging / bulk ingestion. Watch host:disk_write:bytes_per_second"
    fi
    echo "The warning alert needs ~1 min (rate window) + 2 min (for:) above threshold."
    ;;
  exporter-down)
    # Graceful restoration for INT/TERM/normal exit.
    restore() { systemctl start prometheus-node-exporter.service || true; }
    trap restore EXIT INT TERM
    echo "Stopping Node Exporter for 50 seconds; target should become DOWN."
    systemctl stop prometheus-node-exporter.service
    sleep 50
    echo "Restoring exporter."
    ;;
  *) usage; exit 2;;
esac
EPL421_EMBEDDED_FILE_END

# ----- src/experiments/workloads.sh
cat > "$SRC_DIR/experiments/workloads.sh" <<'EPL421_EMBEDDED_FILE_END'
#!/usr/bin/env bash
# Only invoked by run.sh via named systemd transient units.
set -euo pipefail
TEST=$1
DIR=$2
DURATION=$3
BYTES=$4        # disk-space: bytes to allocate; disk-read/write: total bytes/s
JOBS=${5:-4}    # disk-read/write: number of parallel fio jobs
mkdir -p "$DIR"

# fio: one 256 MiB file per job, direct I/O, 1M blocks, iodepth 8 per job.
# --rate is per job, so the total is split evenly across the jobs.
fio_args() {   # sets the FIO array
  FIO=(--name="$1" --directory="$2" --numjobs=1 --size=4G
       --bs=16M --direct=1 --ioengine=libaio --iodepth=64 --group_reporting)
}

case "$TEST" in
  disk-space)
    FILE="$DIR/diskfill.bin"
    cleanup() { rm -f -- "$FILE"; }
    trap cleanup EXIT INT TERM
    # If fallocate fails, do not leave a partial file behind.
    fallocate -l "$BYTES" "$FILE"
    echo "Disk stress: allocated $BYTES bytes. Holding for ${DURATION}s."
    sleep "$DURATION"
    ;;
  disk-read)
    WORK="$DIR/disk-read"
    cleanup() { rm -rf -- "$WORK"; }
    trap cleanup EXIT
    trap 'exit 143' INT TERM
    mkdir -p "$WORK"
    echo "Preparing ${JOBS} x 256 MiB read files (one short write burst)."
    fio_args epl421-read "$WORK"
    fio "${FIO[@]}" --rw=write --output=/dev/null
    echo "Reading at $((BYTES / 1000000)) MB/s total for ${DURATION}s."
    fio "${FIO[@]}" --rw=read --readonly \
         --runtime="$DURATION" --time_based
    ;;
  disk-write)
    WORK="$DIR/disk-write"
    cleanup() { rm -rf -- "$WORK"; }
    trap cleanup EXIT
    trap 'exit 143' INT TERM
    mkdir -p "$WORK"
    echo "Writing at $((BYTES / 1000000)) MB/s total for ${DURATION}s."
    fio_args epl421-write "$WORK"
    fio "${FIO[@]}" --rw=write \
        --runtime="$DURATION" --time_based
    ;;
  *) echo "Unknown test: $TEST" >&2; exit 2;;
esac
EPL421_EMBEDDED_FILE_END

# ----- src/experiments/stop-all.sh
cat > "$SRC_DIR/experiments/stop-all.sh" <<'EPL421_EMBEDDED_FILE_END'
#!/usr/bin/env bash
# Emergency cleanup for EPL421 test units and temporary disk files.
set -euo pipefail
(( EUID == 0 )) || { echo "Run with sudo" >&2; exit 1; }
for type in cpu fork memory disk-space disk-read disk-write network; do
  systemctl stop "epl421-${type}-test.service" 2>/dev/null || true
done
rm -f -- /var/tmp/epl421-lab/diskfill.bin /var/tmp/epl421-lab/write.tmp \
          /var/tmp/epl421-lab/read.bin /var/tmp/epl421-lab/seed.bin
rm -rf -- /var/tmp/epl421-lab/disk-read /var/tmp/epl421-lab/disk-write
systemctl start prometheus-node-exporter.service
printf 'Lab tests stopped; test disk fill removed; Node Exporter running.\n'
EPL421_EMBEDDED_FILE_END

# ----- src/network/start-server.sh
cat > "$SRC_DIR/network/start-server.sh" <<'EPL421_EMBEDDED_FILE_END'
#!/usr/bin/env bash
set -euo pipefail
command -v iperf3 >/dev/null || { echo 'Install with: sudo apt install iperf3'; exit 1; }
echo 'Starting Ubuntu iperf3 server on TCP port 5201.'
echo 'VirtualBox NAT forward: host 127.0.0.1:9003 -> guest :5201'
echo 'Press Ctrl+C to stop the server.'
exec iperf3 -s -p 5201
EPL421_EMBEDDED_FILE_END

# ----- src/grafana/EPL421_Ubuntu_Server_Monitoring.json
cat > "$SRC_DIR/grafana/EPL421_Ubuntu_Server_Monitoring.json" <<'EPL421_EMBEDDED_FILE_END'
{
  "__inputs": [
    {
      "name": "DS_PROMETHEUS",
      "label": "Prometheus data source",
      "description": "Select your Prometheus-VM1 data source",
      "type": "datasource",
      "pluginId": "prometheus",
      "pluginName": "Prometheus"
    }
  ],
  "__requires": [
    {
      "type": "grafana",
      "id": "grafana",
      "name": "Grafana",
      "version": "10.0.0"
    },
    {
      "type": "datasource",
      "id": "prometheus",
      "name": "Prometheus",
      "version": "1.0.0"
    },
    {
      "type": "panel",
      "id": "timeseries",
      "name": "Time series",
      "version": ""
    },
    {
      "type": "panel",
      "id": "gauge",
      "name": "Gauge",
      "version": ""
    },
    {
      "type": "panel",
      "id": "stat",
      "name": "Stat",
      "version": ""
    }
  ],
  "annotations": {
    "list": [
      {
        "builtIn": 1,
        "datasource": {
          "type": "grafana",
          "uid": "-- Grafana --"
        },
        "enable": true,
        "hide": true,
        "iconColor": "rgba(0, 211, 255, 1)",
        "name": "Annotations & Alerts",
        "type": "dashboard"
      }
    ]
  },
  "editable": true,
  "fiscalYearStartMonth": 0,
  "graphTooltip": 1,
  "id": null,
  "links": [],
  "liveNow": false,
  "panels": [
    {
      "id": 1,
      "type": "timeseries",
      "title": "CPU Utilization · History",
      "gridPos": {
        "x": 0,
        "y": 0,
        "w": 16,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:cpu_usage:percent",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "percent",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              },
              {
                "color": "yellow",
                "value": 70
              },
              {
                "color": "red",
                "value": 85
              }
            ]
          },
          "min": 0,
          "max": 100
        },
        "overrides": []
      },
      "options": {
        "tooltip": {
          "mode": "multi",
          "sort": "none"
        },
        "legend": {
          "showLegend": true,
          "displayMode": "list",
          "placement": "bottom",
          "calcs": []
        }
      }
    },
    {
      "id": 2,
      "type": "gauge",
      "title": "CPU · Current",
      "gridPos": {
        "x": 16,
        "y": 0,
        "w": 8,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:cpu_usage:percent",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "percent",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              },
              {
                "color": "yellow",
                "value": 70
              },
              {
                "color": "red",
                "value": 85
              }
            ]
          },
          "min": 0,
          "max": 100
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "auto",
        "showThresholdLabels": false,
        "showThresholdMarkers": true
      }
    },
    {
      "id": 3,
      "type": "timeseries",
      "title": "RAM Utilization · History",
      "gridPos": {
        "x": 0,
        "y": 8,
        "w": 16,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:memory_usage:percent",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "percent",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              },
              {
                "color": "yellow",
                "value": 70
              },
              {
                "color": "red",
                "value": 85
              }
            ]
          },
          "min": 0,
          "max": 100
        },
        "overrides": []
      },
      "options": {
        "tooltip": {
          "mode": "multi",
          "sort": "none"
        },
        "legend": {
          "showLegend": true,
          "displayMode": "list",
          "placement": "bottom",
          "calcs": []
        }
      }
    },
    {
      "id": 4,
      "type": "gauge",
      "title": "RAM · Current",
      "gridPos": {
        "x": 16,
        "y": 8,
        "w": 8,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:memory_usage:percent",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "percent",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              },
              {
                "color": "yellow",
                "value": 70
              },
              {
                "color": "red",
                "value": 85
              }
            ]
          },
          "min": 0,
          "max": 100
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "auto",
        "showThresholdLabels": false,
        "showThresholdMarkers": true
      }
    },
    {
      "id": 5,
      "type": "gauge",
      "title": "Root Filesystem · Used",
      "gridPos": {
        "x": 0,
        "y": 16,
        "w": 8,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:disk_usage:percent",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "percent",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              },
              {
                "color": "yellow",
                "value": 70
              },
              {
                "color": "red",
                "value": 85
              }
            ]
          },
          "min": 0,
          "max": 100
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "auto",
        "showThresholdLabels": false,
        "showThresholdMarkers": true
      }
    },
    {
      "id": 6,
      "type": "timeseries",
      "title": "Disk Reads · Throughput",
      "gridPos": {
        "x": 8,
        "y": 16,
        "w": 8,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:disk_read:bytes_per_second",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "Bps",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              }
            ]
          },
          "min": 0
        },
        "overrides": []
      },
      "options": {
        "tooltip": {
          "mode": "multi",
          "sort": "none"
        },
        "legend": {
          "showLegend": true,
          "displayMode": "list",
          "placement": "bottom",
          "calcs": []
        }
      }
    },
    {
      "id": 7,
      "type": "timeseries",
      "title": "Disk Writes · Throughput",
      "gridPos": {
        "x": 16,
        "y": 16,
        "w": 8,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:disk_write:bytes_per_second",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "Bps",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              }
            ]
          },
          "min": 0
        },
        "overrides": []
      },
      "options": {
        "tooltip": {
          "mode": "multi",
          "sort": "none"
        },
        "legend": {
          "showLegend": true,
          "displayMode": "list",
          "placement": "bottom",
          "calcs": []
        }
      }
    },
    {
      "id": 8,
      "type": "timeseries",
      "title": "Network · Received",
      "gridPos": {
        "x": 0,
        "y": 24,
        "w": 12,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:network_receive:bytes_per_second",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "Bps",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              }
            ]
          },
          "min": 0
        },
        "overrides": []
      },
      "options": {
        "tooltip": {
          "mode": "multi",
          "sort": "none"
        },
        "legend": {
          "showLegend": true,
          "displayMode": "list",
          "placement": "bottom",
          "calcs": []
        }
      }
    },
    {
      "id": 9,
      "type": "timeseries",
      "title": "Network · Transmitted",
      "gridPos": {
        "x": 12,
        "y": 24,
        "w": 12,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:network_transmit:bytes_per_second",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "Bps",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              }
            ]
          },
          "min": 0
        },
        "overrides": []
      },
      "options": {
        "tooltip": {
          "mode": "multi",
          "sort": "none"
        },
        "legend": {
          "showLegend": true,
          "displayMode": "list",
          "placement": "bottom",
          "calcs": []
        }
      }
    },
    {
      "id": 10,
      "type": "stat",
      "title": "Node Exporter · Availability",
      "gridPos": {
        "x": 0,
        "y": 32,
        "w": 24,
        "h": 5
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "up{job=\"node_exporter\"}",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "none",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [
            {
              "type": "value",
              "options": {
                "0": {
                  "text": "DOWN",
                  "color": "red"
                },
                "1": {
                  "text": "UP",
                  "color": "green"
                }
              }
            }
          ],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "red",
                "value": null
              },
              {
                "color": "green",
                "value": 1
              }
            ]
          },
          "min": 0,
          "max": 1
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "auto",
        "textMode": "auto",
        "colorMode": "value",
        "graphMode": "area",
        "justifyMode": "auto"
      },
      "description": "1 = reachable, 0 = target unreachable. No data means query has no matching samples."
    }
  ],
  "refresh": "5s",
  "schemaVersion": 39,
  "tags": [
    "EPL421",
    "Ubuntu",
    "Node Exporter",
    "Prometheus"
  ],
  "templating": {
    "list": []
  },
  "time": {
    "from": "now-15m",
    "to": "now"
  },
  "timepicker": {},
  "timezone": "browser",
  "title": "EPL421 — Ubuntu Server Monitoring",
  "uid": null,
  "version": 1,
  "weekStart": ""
}
EPL421_EMBEDDED_FILE_END

# ----- src/grafana/EPL421_Operations_Center_Clean.json
cat > "$SRC_DIR/grafana/EPL421_Operations_Center_Clean.json" <<'EPL421_EMBEDDED_FILE_END'
{
  "__inputs": [
    {
      "name": "DS_PROMETHEUS",
      "label": "Prometheus data source",
      "description": "Select your Prometheus-VM1 data source",
      "type": "datasource",
      "pluginId": "prometheus",
      "pluginName": "Prometheus"
    }
  ],
  "__requires": [
    {
      "type": "grafana",
      "id": "grafana",
      "name": "Grafana",
      "version": "10.0.0"
    },
    {
      "type": "datasource",
      "id": "prometheus",
      "name": "Prometheus",
      "version": "1.0.0"
    },
    {
      "type": "panel",
      "id": "timeseries",
      "name": "Time series",
      "version": ""
    },
    {
      "type": "panel",
      "id": "gauge",
      "name": "Gauge",
      "version": ""
    },
    {
      "type": "panel",
      "id": "stat",
      "name": "Stat",
      "version": ""
    },
    {
      "type": "panel",
      "id": "table",
      "name": "Table",
      "version": ""
    },
    {
      "type": "panel",
      "id": "text",
      "name": "Text",
      "version": ""
    }
  ],
  "annotations": {
    "list": [
      {
        "builtIn": 1,
        "datasource": {
          "type": "grafana",
          "uid": "-- Grafana --"
        },
        "enable": true,
        "hide": true,
        "iconColor": "rgba(0, 211, 255, 1)",
        "name": "Annotations & Alerts",
        "type": "dashboard"
      }
    ]
  },
  "editable": true,
  "fiscalYearStartMonth": 0,
  "graphTooltip": 1,
  "id": null,
  "links": [],
  "liveNow": false,
  "panels": [
    {
      "id": 101,
      "type": "text",
      "title": "",
      "transparent": true,
      "gridPos": {
        "x": 0,
        "y": 0,
        "w": 24,
        "h": 2
      },
      "options": {
        "mode": "markdown",
        "content": "### ALERT CENTER\nPrometheus-managed alerts · live status · Alertmanager routes notifications"
      }
    },
    {
      "id": 102,
      "type": "stat",
      "title": "Firing alerts",
      "description": "",
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "gridPos": {
        "x": 0,
        "y": 2,
        "w": 6,
        "h": 4
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "count(ALERTS{alertstate=\"firing\",service=\"ubuntu-server\"}) or vector(0)",
          "legendFormat": "",
          "refId": "A",
          "instant": true,
          "range": false
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "none",
          "min": 0,
          "decimals": 0,
          "color": {
            "mode": "thresholds"
          },
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "#7EBFA0",
                "value": null
              },
              {
                "color": "#E25A61",
                "value": 1
              }
            ]
          }
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "horizontal",
        "textMode": "value",
        "colorMode": "value",
        "graphMode": "none",
        "justifyMode": "center",
        "wideLayout": true
      }
    },
    {
      "id": 103,
      "type": "stat",
      "title": "Critical",
      "description": "",
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "gridPos": {
        "x": 6,
        "y": 2,
        "w": 6,
        "h": 4
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "count(ALERTS{alertstate=\"firing\",severity=\"critical\",service=\"ubuntu-server\"}) or vector(0)",
          "legendFormat": "",
          "refId": "A",
          "instant": true,
          "range": false
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "none",
          "min": 0,
          "decimals": 0,
          "color": {
            "mode": "thresholds"
          },
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "#7EBFA0",
                "value": null
              },
              {
                "color": "#E25A61",
                "value": 1
              }
            ]
          }
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "horizontal",
        "textMode": "value",
        "colorMode": "value",
        "graphMode": "none",
        "justifyMode": "center",
        "wideLayout": true
      }
    },
    {
      "id": 104,
      "type": "stat",
      "title": "Warning",
      "description": "",
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "gridPos": {
        "x": 12,
        "y": 2,
        "w": 6,
        "h": 4
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "count(ALERTS{alertstate=\"firing\",severity=\"warning\",service=\"ubuntu-server\"}) or vector(0)",
          "legendFormat": "",
          "refId": "A",
          "instant": true,
          "range": false
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "none",
          "min": 0,
          "decimals": 0,
          "color": {
            "mode": "thresholds"
          },
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "#7EBFA0",
                "value": null
              },
              {
                "color": "#E5AF50",
                "value": 1
              }
            ]
          }
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "horizontal",
        "textMode": "value",
        "colorMode": "value",
        "graphMode": "none",
        "justifyMode": "center",
        "wideLayout": true
      }
    },
    {
      "id": 105,
      "type": "stat",
      "title": "Pending",
      "description": "",
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "gridPos": {
        "x": 18,
        "y": 2,
        "w": 6,
        "h": 4
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "count(ALERTS{alertstate=\"pending\",service=\"ubuntu-server\"}) or vector(0)",
          "legendFormat": "",
          "refId": "A",
          "instant": true,
          "range": false
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "none",
          "min": 0,
          "decimals": 0,
          "color": {
            "mode": "thresholds"
          },
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "#7EBFA0",
                "value": null
              },
              {
                "color": "#E5AF50",
                "value": 1
              }
            ]
          }
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "horizontal",
        "textMode": "value",
        "colorMode": "value",
        "graphMode": "none",
        "justifyMode": "center",
        "wideLayout": true
      }
    },
    {
      "id": 106,
      "type": "table",
      "title": "Live incident feed",
      "description": "Current firing and pending Prometheus alerts. Alertmanager may silence or inhibit notifications independently. An empty table means no active alerts.",
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "gridPos": {
        "x": 0,
        "y": 6,
        "w": 15,
        "h": 10
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "ALERTS{service=\"ubuntu-server\"}",
          "legendFormat": "",
          "refId": "A",
          "instant": true,
          "range": false,
          "format": "table"
        }
      ],
      "transformations": [
        {
          "id": "organize",
          "options": {
            "excludeByName": {
              "Time": true,
              "Value": true,
              "__name__": true,
              "ALERTS": true,
              "service": true,
              "job": true,
              "exported_job": true
            },
            "indexByName": {
              "alertname": 0,
              "severity": 1,
              "alertstate": 2,
              "category": 3,
              "instance": 4
            },
            "renameByName": {
              "alertname": "Alert",
              "severity": "Severity",
              "alertstate": "State",
              "category": "Resource",
              "instance": "Target"
            }
          }
        }
      ],
      "fieldConfig": {
        "defaults": {
          "custom": {
            "align": "auto",
            "cellOptions": {
              "type": "auto"
            },
            "inspect": false
          }
        },
        "overrides": [
          {
            "matcher": {
              "id": "byName",
              "options": "Severity"
            },
            "properties": [
              {
                "id": "custom.cellOptions",
                "value": {
                  "type": "color-text"
                }
              },
              {
                "id": "mappings",
                "value": [
                  {
                    "type": "value",
                    "options": {
                      "critical": {
                        "text": "CRITICAL",
                        "color": "red"
                      },
                      "warning": {
                        "text": "WARNING",
                        "color": "yellow"
                      }
                    }
                  }
                ]
              }
            ]
          },
          {
            "matcher": {
              "id": "byName",
              "options": "State"
            },
            "properties": [
              {
                "id": "mappings",
                "value": [
                  {
                    "type": "value",
                    "options": {
                      "firing": {
                        "text": "Firing",
                        "color": "red"
                      },
                      "pending": {
                        "text": "Pending",
                        "color": "yellow"
                      }
                    }
                  }
                ]
              }
            ]
          }
        ]
      },
      "options": {
        "showHeader": true,
        "cellHeight": "md",
        "footer": {
          "show": false
        }
      }
    },
    {
      "id": 107,
      "type": "timeseries",
      "title": "Alert activity · last 30 minutes",
      "description": "Counts of firing critical and warning alerts. Data is reconstructed from Prometheus ALERTS time series.",
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "gridPos": {
        "x": 15,
        "y": 6,
        "w": 9,
        "h": 10
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "count(ALERTS{alertstate=\"firing\",severity=\"critical\",service=\"ubuntu-server\"}) or vector(0)",
          "legendFormat": "Critical",
          "refId": "A",
          "instant": false,
          "range": true
        },
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "count(ALERTS{alertstate=\"firing\",severity=\"warning\",service=\"ubuntu-server\"}) or vector(0)",
          "legendFormat": "Warning",
          "refId": "B",
          "instant": false,
          "range": true
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "none",
          "decimals": 0,
          "min": 0,
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "stepAfter",
            "lineWidth": 2,
            "fillOpacity": 8,
            "showPoints": "never",
            "spanNulls": false,
            "axisLabel": "Firing alerts"
          }
        },
        "overrides": [
          {
            "matcher": {
              "id": "byName",
              "options": "Critical"
            },
            "properties": [
              {
                "id": "color",
                "value": {
                  "mode": "fixed",
                  "fixedColor": "#E25A61"
                }
              }
            ]
          },
          {
            "matcher": {
              "id": "byName",
              "options": "Warning"
            },
            "properties": [
              {
                "id": "color",
                "value": {
                  "mode": "fixed",
                  "fixedColor": "#E5AF50"
                }
              }
            ]
          }
        ]
      },
      "options": {
        "legend": {
          "showLegend": true,
          "displayMode": "list",
          "placement": "bottom"
        },
        "tooltip": {
          "mode": "multi"
        }
      }
    },
    {
      "id": 108,
      "type": "text",
      "title": "",
      "transparent": true,
      "gridPos": {
        "x": 0,
        "y": 16,
        "w": 24,
        "h": 2
      },
      "options": {
        "mode": "markdown",
        "content": "### RESOURCE WATCH\nCompact firing-alert counts by affected subsystem"
      }
    },
    {
      "id": 109,
      "type": "stat",
      "title": "CPU",
      "description": "Number of firing alerts in this resource category",
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "gridPos": {
        "x": 0,
        "y": 18,
        "w": 6,
        "h": 4
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "count(ALERTS{alertstate=\"firing\",service=\"ubuntu-server\",category=\"cpu\"}) or vector(0)",
          "legendFormat": "",
          "refId": "A",
          "instant": true,
          "range": false
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "none",
          "min": 0,
          "decimals": 0,
          "color": {
            "mode": "thresholds"
          },
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "#7EBFA0",
                "value": null
              },
              {
                "color": "#E5AF50",
                "value": 1
              }
            ]
          }
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "horizontal",
        "textMode": "value",
        "colorMode": "value",
        "graphMode": "none",
        "justifyMode": "center",
        "wideLayout": true
      }
    },
    {
      "id": 110,
      "type": "stat",
      "title": "Memory",
      "description": "Number of firing alerts in this resource category",
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "gridPos": {
        "x": 6,
        "y": 18,
        "w": 6,
        "h": 4
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "count(ALERTS{alertstate=\"firing\",service=\"ubuntu-server\",category=\"memory\"}) or vector(0)",
          "legendFormat": "",
          "refId": "A",
          "instant": true,
          "range": false
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "none",
          "min": 0,
          "decimals": 0,
          "color": {
            "mode": "thresholds"
          },
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "#7EBFA0",
                "value": null
              },
              {
                "color": "#E5AF50",
                "value": 1
              }
            ]
          }
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "horizontal",
        "textMode": "value",
        "colorMode": "value",
        "graphMode": "none",
        "justifyMode": "center",
        "wideLayout": true
      }
    },
    {
      "id": 111,
      "type": "stat",
      "title": "Storage",
      "description": "Number of firing alerts in this resource category",
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "gridPos": {
        "x": 12,
        "y": 18,
        "w": 6,
        "h": 4
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "count(ALERTS{alertstate=\"firing\",service=\"ubuntu-server\",category=~\"disk|disk_read|disk_write\"}) or vector(0)",
          "legendFormat": "",
          "refId": "A",
          "instant": true,
          "range": false
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "none",
          "min": 0,
          "decimals": 0,
          "color": {
            "mode": "thresholds"
          },
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "#7EBFA0",
                "value": null
              },
              {
                "color": "#E5AF50",
                "value": 1
              }
            ]
          }
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "horizontal",
        "textMode": "value",
        "colorMode": "value",
        "graphMode": "none",
        "justifyMode": "center",
        "wideLayout": true
      }
    },
    {
      "id": 112,
      "type": "stat",
      "title": "Network",
      "description": "Number of firing alerts in this resource category",
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "gridPos": {
        "x": 18,
        "y": 18,
        "w": 6,
        "h": 4
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "count(ALERTS{alertstate=\"firing\",service=\"ubuntu-server\",category=~\"network_receive|network_transmit\"}) or vector(0)",
          "legendFormat": "",
          "refId": "A",
          "instant": true,
          "range": false
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "none",
          "min": 0,
          "decimals": 0,
          "color": {
            "mode": "thresholds"
          },
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "#7EBFA0",
                "value": null
              },
              {
                "color": "#E5AF50",
                "value": 1
              }
            ]
          }
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "horizontal",
        "textMode": "value",
        "colorMode": "value",
        "graphMode": "none",
        "justifyMode": "center",
        "wideLayout": true
      }
    },
    {
      "id": 113,
      "type": "text",
      "title": "",
      "transparent": true,
      "gridPos": {
        "x": 0,
        "y": 22,
        "w": 24,
        "h": 2
      },
      "options": {
        "mode": "markdown",
        "content": "### SYSTEM TELEMETRY\nRaw health trends from the Ubuntu Server · recorded via Prometheus"
      }
    },
    {
      "id": 1,
      "type": "timeseries",
      "title": "CPU Utilization · History",
      "gridPos": {
        "x": 0,
        "y": 24,
        "w": 16,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:cpu_usage:percent",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "percent",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              },
              {
                "color": "yellow",
                "value": 70
              },
              {
                "color": "red",
                "value": 85
              }
            ]
          },
          "min": 0,
          "max": 100
        },
        "overrides": []
      },
      "options": {
        "tooltip": {
          "mode": "multi",
          "sort": "none"
        },
        "legend": {
          "showLegend": true,
          "displayMode": "list",
          "placement": "bottom",
          "calcs": []
        }
      }
    },
    {
      "id": 2,
      "type": "gauge",
      "title": "CPU · Current",
      "gridPos": {
        "x": 16,
        "y": 24,
        "w": 8,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:cpu_usage:percent",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "percent",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              },
              {
                "color": "yellow",
                "value": 70
              },
              {
                "color": "red",
                "value": 85
              }
            ]
          },
          "min": 0,
          "max": 100
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "auto",
        "showThresholdLabels": false,
        "showThresholdMarkers": true
      }
    },
    {
      "id": 3,
      "type": "timeseries",
      "title": "RAM Utilization · History",
      "gridPos": {
        "x": 0,
        "y": 32,
        "w": 16,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:memory_usage:percent",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "percent",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              },
              {
                "color": "yellow",
                "value": 70
              },
              {
                "color": "red",
                "value": 85
              }
            ]
          },
          "min": 0,
          "max": 100
        },
        "overrides": []
      },
      "options": {
        "tooltip": {
          "mode": "multi",
          "sort": "none"
        },
        "legend": {
          "showLegend": true,
          "displayMode": "list",
          "placement": "bottom",
          "calcs": []
        }
      }
    },
    {
      "id": 4,
      "type": "gauge",
      "title": "RAM · Current",
      "gridPos": {
        "x": 16,
        "y": 32,
        "w": 8,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:memory_usage:percent",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "percent",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              },
              {
                "color": "yellow",
                "value": 70
              },
              {
                "color": "red",
                "value": 85
              }
            ]
          },
          "min": 0,
          "max": 100
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "auto",
        "showThresholdLabels": false,
        "showThresholdMarkers": true
      }
    },
    {
      "id": 5,
      "type": "gauge",
      "title": "Root Filesystem · Used",
      "gridPos": {
        "x": 0,
        "y": 40,
        "w": 8,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:disk_usage:percent",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "percent",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              },
              {
                "color": "yellow",
                "value": 70
              },
              {
                "color": "red",
                "value": 85
              }
            ]
          },
          "min": 0,
          "max": 100
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "auto",
        "showThresholdLabels": false,
        "showThresholdMarkers": true
      }
    },
    {
      "id": 6,
      "type": "timeseries",
      "title": "Disk Reads · Throughput",
      "gridPos": {
        "x": 8,
        "y": 40,
        "w": 8,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:disk_read:bytes_per_second",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "Bps",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              }
            ]
          },
          "min": 0
        },
        "overrides": []
      },
      "options": {
        "tooltip": {
          "mode": "multi",
          "sort": "none"
        },
        "legend": {
          "showLegend": true,
          "displayMode": "list",
          "placement": "bottom",
          "calcs": []
        }
      }
    },
    {
      "id": 7,
      "type": "timeseries",
      "title": "Disk Writes · Throughput",
      "gridPos": {
        "x": 16,
        "y": 40,
        "w": 8,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:disk_write:bytes_per_second",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "Bps",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              }
            ]
          },
          "min": 0
        },
        "overrides": []
      },
      "options": {
        "tooltip": {
          "mode": "multi",
          "sort": "none"
        },
        "legend": {
          "showLegend": true,
          "displayMode": "list",
          "placement": "bottom",
          "calcs": []
        }
      }
    },
    {
      "id": 8,
      "type": "timeseries",
      "title": "Network · Received",
      "gridPos": {
        "x": 0,
        "y": 48,
        "w": 12,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:network_receive:bytes_per_second",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "Bps",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              }
            ]
          },
          "min": 0
        },
        "overrides": []
      },
      "options": {
        "tooltip": {
          "mode": "multi",
          "sort": "none"
        },
        "legend": {
          "showLegend": true,
          "displayMode": "list",
          "placement": "bottom",
          "calcs": []
        }
      }
    },
    {
      "id": 9,
      "type": "timeseries",
      "title": "Network · Transmitted",
      "gridPos": {
        "x": 12,
        "y": 48,
        "w": 12,
        "h": 8
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "host:network_transmit:bytes_per_second",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "Bps",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "green",
                "value": null
              }
            ]
          },
          "min": 0
        },
        "overrides": []
      },
      "options": {
        "tooltip": {
          "mode": "multi",
          "sort": "none"
        },
        "legend": {
          "showLegend": true,
          "displayMode": "list",
          "placement": "bottom",
          "calcs": []
        }
      }
    },
    {
      "id": 10,
      "type": "stat",
      "title": "Node Exporter · Availability",
      "gridPos": {
        "x": 0,
        "y": 56,
        "w": 24,
        "h": 5
      },
      "datasource": {
        "type": "prometheus",
        "uid": "${DS_PROMETHEUS}"
      },
      "targets": [
        {
          "datasource": {
            "type": "prometheus",
            "uid": "${DS_PROMETHEUS}"
          },
          "editorMode": "code",
          "expr": "up{job=\"node_exporter\"}",
          "legendFormat": "{{instance}}",
          "range": true,
          "refId": "A"
        }
      ],
      "fieldConfig": {
        "defaults": {
          "unit": "none",
          "color": {
            "mode": "palette-classic"
          },
          "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": 15,
            "showPoints": "never",
            "spanNulls": false,
            "axisPlacement": "auto"
          },
          "mappings": [
            {
              "type": "value",
              "options": {
                "0": {
                  "text": "DOWN",
                  "color": "red"
                },
                "1": {
                  "text": "UP",
                  "color": "green"
                }
              }
            }
          ],
          "thresholds": {
            "mode": "absolute",
            "steps": [
              {
                "color": "red",
                "value": null
              },
              {
                "color": "green",
                "value": 1
              }
            ]
          },
          "min": 0,
          "max": 1
        },
        "overrides": []
      },
      "options": {
        "reduceOptions": {
          "values": false,
          "calcs": [
            "lastNotNull"
          ],
          "fields": ""
        },
        "orientation": "auto",
        "textMode": "auto",
        "colorMode": "value",
        "graphMode": "area",
        "justifyMode": "auto"
      },
      "description": "1 = reachable, 0 = target unreachable. No data means query has no matching samples."
    }
  ],
  "refresh": "5s",
  "schemaVersion": 39,
  "tags": [
    "EPL421",
    "Prometheus",
    "Alertmanager",
    "Ubuntu",
    "Operations"
  ],
  "templating": {
    "list": []
  },
  "time": {
    "from": "now-30m",
    "to": "now"
  },
  "timepicker": {},
  "timezone": "browser",
  "title": "EPL421 | Critical Server · Operations Center",
  "uid": "epl421-ops-center-v3",
  "version": 1,
  "weekStart": "",
  "description": "Clean monitoring and Prometheus-managed alert overview. Alerts shown from Prometheus ALERTS time series; Alertmanager handles routing."
}
EPL421_EMBEDDED_FILE_END
# ---- end of embedded sources ----------------------------------------------
SRC_DIR=${SRC_DIR:-"$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/src"}
for f in responder/receiver.py responder/responder.py responder/alertlog.py \
         responder/respondctl_web.py responder/parse_alerts.py responder/uninstall.sh \
         responder/systemd/epl421-webhook.service responder/systemd/epl421-console.service \
         experiments/run.sh experiments/workloads.sh experiments/stop-all.sh \
         network/start-server.sh \
         grafana/EPL421_Ubuntu_Server_Monitoring.json grafana/EPL421_Operations_Center_Clean.json; do
  [[ -f $SRC_DIR/$f ]] || die "Missing source file: $SRC_DIR/$f"
done
echo "Installing for user '$RUN_USER' from $SRC_DIR"

# -----------------------------------------------------------------------------
# 1. Packages: monitoring stack + responder/experiment dependencies
# -----------------------------------------------------------------------------
log 'Installing packages (Prometheus, Node Exporter, Alertmanager, tools)'
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y \
  prometheus prometheus-node-exporter prometheus-alertmanager \
  python3 sysstat stress-ng iperf3 fio \
  wget gnupg ca-certificates curl iproute2
# Transitional on recent releases (apt speaks HTTPS natively); not fatal if absent.
apt-get install -y apt-transport-https || warn 'apt-transport-https not available (not needed)'

# -----------------------------------------------------------------------------
# 2. Grafana OSS from Grafana's signed APT repository
# -----------------------------------------------------------------------------
log 'Installing Grafana OSS from apt.grafana.com (signed repository)'
install -d -m 0755 /etc/apt/keyrings
wget -q -O /etc/apt/keyrings/grafana.asc https://apt.grafana.com/gpg-full.key
chmod 644 /etc/apt/keyrings/grafana.asc
echo "deb [signed-by=/etc/apt/keyrings/grafana.asc] https://apt.grafana.com stable main" \
  > /etc/apt/sources.list.d/grafana.list
apt-get update
apt-get install -y grafana

# -----------------------------------------------------------------------------
# 3. Which disk holds the root filesystem? (for the disk I/O recording rules)
# -----------------------------------------------------------------------------
detect_root_disk() {
  local src
  src=$(findmnt -n -o SOURCE / 2>/dev/null || true)
  src=${src%%\[*}                       # btrfs: /dev/sda2[/@] -> /dev/sda2
  [[ $src == /dev/* ]] || return 0
  # Walk down through partitions / LVM / crypt to the physical disk.
  lsblk -s -n -r -o NAME,TYPE "$src" 2>/dev/null | awk '$2 == "disk" { print $1; exit }'
}
DISK_DEVICE=$(detect_root_disk || true)
DISK_DEVICE=${DISK_DEVICE:-sda}
[[ $DISK_DEVICE =~ ^[a-zA-Z0-9_-]+$ ]] || DISK_DEVICE=sda
log "Root filesystem disk: $DISK_DEVICE (used in the disk read/write rules)"

# -----------------------------------------------------------------------------
# 4. Prometheus configuration
# -----------------------------------------------------------------------------
log 'Writing Prometheus configuration and rules'
install -d -m 0755 "$RULES_DIR"
# Keep the packaged original once, for reference
if [[ -f $PROM_DIR/prometheus.yml && ! -f $PROM_DIR/prometheus.yml.epl421-orig ]]; then
  cp -p "$PROM_DIR/prometheus.yml" "$PROM_DIR/prometheus.yml.epl421-orig"
fi

cat > "$PROM_DIR/prometheus.yml" <<'EOF'
# EPL421 - Prometheus configuration
# Scrape and evaluate every 5 seconds: finer detail and faster detection,
# at the cost of more stored samples, CPU and scrape traffic
# (Prometheus' own default is 1 minute).
global:
  scrape_interval: 5s
  evaluation_interval: 5s

# Recording rules (derived metrics) and alerting rules
rule_files:
  - /etc/prometheus/rules/monitoring.yml
  - /etc/prometheus/rules/alerts.yml

# Send firing / resolved alerts to the local Alertmanager
alerting:
  alertmanagers:
    - static_configs:
        - targets:
            - '127.0.0.1:9093'

# Scrape the host metrics exposed by Node Exporter
scrape_configs:
  - job_name: node_exporter
    static_configs:
      - targets: ['localhost:9100']
EOF

# Recording rules. Unquoted here-document: ${DISK_DEVICE} is filled in.
cat > "$RULES_DIR/monitoring.yml" <<EOF
# EPL421 - recording rules, evaluated every 5 seconds
groups:
  - name: ubuntu_server_monitoring
    interval: 5s
    rules:
      # CPU utilization percentage
      - record: host:cpu_usage:percent
        expr: |
          100 * (1 - avg by (instance) (
            rate(node_cpu_seconds_total{mode="idle"}[1m])
          ))
      # Memory utilization percentage
      - record: host:memory_usage:percent
        expr: |
          100 * (1 -
            node_memory_MemAvailable_bytes /
            node_memory_MemTotal_bytes
          )
      # Root filesystem utilization percentage
      - record: host:disk_usage:percent
        expr: |
          100 * (1 -
            node_filesystem_avail_bytes{mountpoint="/"} /
            node_filesystem_size_bytes{mountpoint="/"}
          )
      # Disk read throughput in bytes/second (physical disk: ${DISK_DEVICE})
      - record: host:disk_read:bytes_per_second
        expr: |
          rate(node_disk_read_bytes_total{device="${DISK_DEVICE}"}[1m])
      # Disk write throughput in bytes/second (physical disk: ${DISK_DEVICE})
      - record: host:disk_write:bytes_per_second
        expr: |
          rate(node_disk_written_bytes_total{device="${DISK_DEVICE}"}[1m])
      # Network receive throughput in bytes/second
      - record: host:network_receive:bytes_per_second
        expr: |
          sum by (instance) (
            rate(node_network_receive_bytes_total{
              device!~"lo|veth.*|docker.*"
            }[1m])
          )
      # Network transmit throughput in bytes/second
      - record: host:network_transmit:bytes_per_second
        expr: |
          sum by (instance) (
            rate(node_network_transmit_bytes_total{
              device!~"lo|veth.*|docker.*"
            }[1m])
          )
EOF

# Alerting rules. Quoted here-document: {{ \$labels }} / \$value stay literal.
cat > "$RULES_DIR/alerts.yml" <<'EOF'
# EPL421 - alerting rules
# "for:" = how long the condition must hold before the alert becomes Firing
# (reduces false positives from short spikes).
# Network thresholds: 80% (warning) / 95% (critical) of iperf3 benchmarks
#   receive  173 Mbit/s = 21,625,000 B/s -> 17,300,000 / 20,543,750 B/s
#   transmit 156 Mbit/s = 19,500,000 B/s -> 15,600,000 / 18,525,000 B/s
# Disk I/O thresholds: fio benchmark 227 MiB/s (~238 MB/s); warning/critical
#   set conservatively at 150 / 200 MB/s to warn earlier.
groups:
  - name: critical_server_resources
    interval: 5s
    rules:

      # ============================================
      # CPU
      # ============================================

      - alert: HighCPUUsage
        expr: host:cpu_usage:percent > 80
        for: 2m
        labels:
          severity: warning
          category: cpu
          service: ubuntu-server
        annotations:
          summary: "High CPU usage on {{ $labels.instance }}"
          description: "CPU utilization: {{ printf \"%.1f\" $value }}%"
          action: "Investigate CPU-intensive processes."

      - alert: CriticalCPUUsage
        expr: host:cpu_usage:percent > 95
        for: 30s
        labels:
          severity: critical
          category: cpu
          service: ubuntu-server
        annotations:
          summary: "Critical CPU usage on {{ $labels.instance }}"
          description: "CPU utilization: {{ printf \"%.1f\" $value }}%"
          action: "Identify and contain nonessential workloads."

      # ============================================
      # MEMORY
      # ============================================

      - alert: HighMemoryUsage
        expr: host:memory_usage:percent > 65
        for: 2m
        labels:
          severity: warning
          category: memory
          service: ubuntu-server
        annotations:
          summary: "High memory usage on {{ $labels.instance }}"
          description: "Memory utilization: {{ printf \"%.1f\" $value }}%"
          action: "Identify memory-intensive workloads."

      - alert: CriticalMemoryUsage
        expr: host:memory_usage:percent > 80
        for: 30s
        labels:
          severity: critical
          category: memory
          service: ubuntu-server
        annotations:
          summary: "Critical memory usage on {{ $labels.instance }}"
          description: "Memory utilization: {{ printf \"%.1f\" $value }}%"
          action: "Investigate memory pressure and OOM risk."

      # ============================================
      # DISK SPACE
      # ============================================

      - alert: HighDiskUsage
        expr: host:disk_usage:percent > 80
        for: 5m
        labels:
          severity: warning
          category: disk
          service: ubuntu-server
        annotations:
          summary: "Root filesystem above 80% on {{ $labels.instance }}"
          description: "Root filesystem usage: {{ printf \"%.1f\" $value }}%"
          action: "Inspect disk usage and retention."

      - alert: CriticalDiskUsage
        expr: host:disk_usage:percent > 90
        for: 1m
        labels:
          severity: critical
          category: disk
          service: ubuntu-server
        annotations:
          summary: "Critical root filesystem utilization"
          description: "Filesystem usage: {{ printf \"%.1f\" $value }}%"
          action: "Protect free space and investigate disk growth."

      # ============================================
      # DISK READ THROUGHPUT
      # ============================================

      - alert: HighDiskRead
        expr: host:disk_read:bytes_per_second > 150000000
        for: 2m
        labels:
          severity: warning
          category: disk_read
          service: ubuntu-server
        annotations:
          summary: "High disk read throughput"
          description: "Disk read rate: {{ printf \"%.0f\" $value }} bytes/s"
          action: "Investigate sustained disk-reading workloads."

      - alert: CriticalDiskRead
        expr: host:disk_read:bytes_per_second > 200000000
        for: 30s
        labels:
          severity: critical
          category: disk_read
          service: ubuntu-server
        annotations:
          summary: "Critical disk read throughput"
          description: "Disk read rate: {{ printf \"%.0f\" $value }} bytes/s"
          action: "Investigate and throttle noncritical disk readers."

      # ============================================
      # DISK WRITE THROUGHPUT
      # ============================================

      - alert: HighDiskWrite
        expr: host:disk_write:bytes_per_second > 150000000
        for: 2m
        labels:
          severity: warning
          category: disk_write
          service: ubuntu-server
        annotations:
          summary: "High disk write throughput"
          description: "Disk write rate: {{ printf \"%.0f\" $value }} bytes/s"
          action: "Investigate sustained disk-writing workloads."

      - alert: CriticalDiskWrite
        expr: host:disk_write:bytes_per_second > 200000000
        for: 30s
        labels:
          severity: critical
          category: disk_write
          service: ubuntu-server
        annotations:
          summary: "Critical disk write throughput"
          description: "Disk write rate: {{ printf \"%.0f\" $value }} bytes/s"
          action: "Investigate and throttle noncritical disk writers."

      # ============================================
      # NETWORK RECEIVE (benchmark 173 Mbit/s)
      # ============================================

      - alert: HighNetworkReceive
        expr: host:network_receive:bytes_per_second > 17300000
        for: 1m
        labels:
          severity: warning
          category: network_receive
          service: ubuntu-server
        annotations:
          summary: "High incoming network throughput"
          description: "Inbound rate: {{ printf \"%.0f\" $value }} bytes/s"
          action: "Investigate incoming connections and traffic sources."

      - alert: CriticalNetworkReceive
        expr: host:network_receive:bytes_per_second > 20543750
        for: 30s
        labels:
          severity: critical
          category: network_receive
          service: ubuntu-server
        annotations:
          summary: "Critical incoming network throughput"
          description: "Inbound rate: {{ printf \"%.0f\" $value }} bytes/s"
          action: "Investigate traffic patterns and possible flooding."

      # ============================================
      # NETWORK TRANSMIT (benchmark 156 Mbit/s)
      # ============================================

      - alert: HighNetworkTransmit
        expr: host:network_transmit:bytes_per_second > 15600000
        for: 1m
        labels:
          severity: warning
          category: network_transmit
          service: ubuntu-server
        annotations:
          summary: "High outgoing network throughput"
          description: "Outbound rate: {{ printf \"%.0f\" $value }} bytes/s"
          action: "Investigate outgoing traffic."

      - alert: CriticalNetworkTransmit
        expr: host:network_transmit:bytes_per_second > 18525000
        for: 30s
        labels:
          severity: critical
          category: network_transmit
          service: ubuntu-server
        annotations:
          summary: "Critical outgoing network throughput"
          description: "Outbound rate: {{ printf \"%.0f\" $value }} bytes/s"
          action: "Investigate excessive outbound transfers."

      # ============================================
      # MONITORING AVAILABILITY
      # ============================================

      - alert: NodeExporterDown
        expr: up{job="node_exporter"} == 0
        for: 15s
        labels:
          severity: critical
          category: availability
          service: ubuntu-server
        annotations:
          summary: "Node Exporter unreachable"
          description: "Scraping failed for {{ $labels.instance }}."
          action: "Check exporter service and network connectivity."

      - alert: NodeExporterTargetMissing
        expr: absent(up{job="node_exporter"})
        for: 30s
        labels:
          severity: critical
          category: availability
          service: ubuntu-server
        annotations:
          summary: "Node Exporter target missing"
          description: "No Node Exporter target exists in Prometheus."
          action: "Check target configuration and service discovery."
EOF
chmod 0644 "$PROM_DIR/prometheus.yml" "$RULES_DIR/monitoring.yml" "$RULES_DIR/alerts.yml"

promtool check rules "$RULES_DIR/monitoring.yml" "$RULES_DIR/alerts.yml"
promtool check config "$PROM_DIR/prometheus.yml"
ok 'promtool: configuration and rules are valid'

# -----------------------------------------------------------------------------
# 5. Alertmanager configuration (grouping, routing to the webhook, inhibition)
# -----------------------------------------------------------------------------
log 'Writing Alertmanager configuration'
if [[ -f $PROM_DIR/alertmanager.yml && ! -f $PROM_DIR/alertmanager.yml.epl421-orig ]]; then
  cp -p "$PROM_DIR/alertmanager.yml" "$PROM_DIR/alertmanager.yml.epl421-orig"
fi

cat > "$PROM_DIR/alertmanager.yml" <<'EOF'
# EPL421 - Alertmanager configuration
global:
  # Mark an alert resolved if Prometheus stops sending updates for 2 minutes
  resolve_timeout: 2m

route:
  # Default destination for all alerts
  receiver: incident-webhook
  group_by: ['service', 'instance', 'category']
  # Wait 5 s after the first alert of a new group, so related alerts are bundled
  group_wait: 5s
  # Wait 30 s before sending alerts newly added to an existing group
  group_interval: 30s
  # Re-send every minute while unresolved (lab value; production uses hours)
  repeat_interval: 1m

receivers:
  - name: incident-webhook
    webhook_configs:
      - url: 'http://127.0.0.1:8085/alerts'
        # Also notify when the alert is resolved
        send_resolved: true

# A firing critical alert mutes the matching warning notification
inhibit_rules:
  - source_matchers:
      - severity="critical"
    target_matchers:
      - severity="warning"
    equal: ['service', 'instance', 'category']
EOF
chmod 0644 "$PROM_DIR/alertmanager.yml"
amtool check-config "$PROM_DIR/alertmanager.yml"
ok 'amtool: Alertmanager configuration is valid'

# -----------------------------------------------------------------------------
# 6. systemd drop-ins: priority for the monitoring stack, Grafana listen address
# -----------------------------------------------------------------------------
log 'Raising scheduling priority of the monitoring services (Nice=-10)'
for svc in prometheus prometheus-node-exporter prometheus-alertmanager grafana-server; do
  install -d -m 0755 "/etc/systemd/system/$svc.service.d"
  cat > "/etc/systemd/system/$svc.service.d/epl421-priority.conf" <<'EOF'
# EPL421: higher CPU priority so the stress experiments do not starve monitoring
[Service]
Nice=-10
EOF
done

# Grafana listens on the VM interface (reached from the Windows host through
# VirtualBox NAT 127.0.0.1:9001 -> guest 3000). Same as the [server] section
# of grafana.ini, set through environment variables Grafana reads at start.
cat > /etc/systemd/system/grafana-server.service.d/epl421-listen.conf <<'EOF'
# EPL421: equivalent to grafana.ini [server] protocol/http_addr/http_port
[Service]
Environment=GF_SERVER_PROTOCOL=http
Environment=GF_SERVER_HTTP_ADDR=0.0.0.0
Environment=GF_SERVER_HTTP_PORT=3000
EOF

# -----------------------------------------------------------------------------
# 7. Grafana provisioning: data sources and the two dashboards
# -----------------------------------------------------------------------------
log 'Provisioning Grafana data sources and dashboards'
install -d -m 0755 /etc/grafana/provisioning/datasources /etc/grafana/provisioning/dashboards
cat > /etc/grafana/provisioning/datasources/epl421.yaml <<EOF
# EPL421 - Grafana data sources
apiVersion: 1
datasources:
  # Prometheus: metrics + Prometheus-managed alert rules ("Manage alerts via Alerting UI")
  - name: Prometheus-VM1
    uid: ${GRAFANA_DS_UID}
    type: prometheus
    access: proxy
    url: http://localhost:9090
    isDefault: true
    jsonData:
      timeInterval: 5s          # matches the 5 s scrape interval
      manageAlerts: true
      prometheusType: Prometheus
  # External Prometheus Alertmanager: active notifications and silences
  - name: Prometheus-Alertmanager
    uid: prometheus-alertmanager
    type: alertmanager
    access: proxy
    url: http://localhost:9093
    jsonData:
      implementation: prometheus
      handleGrafanaManagedAlerts: false
EOF

cat > /etc/grafana/provisioning/dashboards/epl421.yaml <<EOF
# EPL421 - dashboards loaded from ${GRAFANA_DASH_DIR}
apiVersion: 1
providers:
  - name: EPL421
    folder: EPL421
    type: file
    disableDeletion: false
    allowUiUpdates: true
    updateIntervalSeconds: 30
    options:
      path: ${GRAFANA_DASH_DIR}
EOF
chmod 0644 /etc/grafana/provisioning/datasources/epl421.yaml /etc/grafana/provisioning/dashboards/epl421.yaml
chgrp grafana /etc/grafana/provisioning/datasources/epl421.yaml /etc/grafana/provisioning/dashboards/epl421.yaml 2>/dev/null || true

install -d -m 0755 "$GRAFANA_DASH_DIR"
for json in EPL421_Ubuntu_Server_Monitoring.json EPL421_Operations_Center_Clean.json; do
  # The exported JSON refers to its data source as ${DS_PROMETHEUS}; point it
  # at the provisioned Prometheus-VM1 data source.
  sed "s/\${DS_PROMETHEUS}/${GRAFANA_DS_UID}/g" "$SRC_DIR/grafana/$json" > "$GRAFANA_DASH_DIR/$json"
  chmod 0644 "$GRAFANA_DASH_DIR/$json"
done
ok "dashboards in $GRAFANA_DASH_DIR"

# -----------------------------------------------------------------------------
# 8. Incident responder: webhook (receiver.py + responder.py), console, CLI
#    Same steps as src/responder/install.sh, plus experiments and network script
# -----------------------------------------------------------------------------
log "Installing the incident responder in $APP (services run as '$RUN_USER')"
# Remove the mitigation pieces of an earlier version, if present.
rm -f /etc/sudoers.d/epl421-actions /usr/local/sbin/epl421-safe-action

install -d -o root -g root -m 0755 "$APP" "$APP/experiments" "$APP/network"
install -d -o root -g root -m 0700 "$LAB"
install -d -o "$RUN_USER" -g "$RUN_GROUP" -m 0700 "$DATA"
for name in incidents diagnostics cleared; do
  touch "$DATA/$name.jsonl"
  chown "$RUN_USER:$RUN_GROUP" "$DATA/$name.jsonl"
  chmod 0600 "$DATA/$name.jsonl"
done

# Application files are root-owned so the service account cannot modify them.
for f in receiver.py responder.py respondctl_web.py alertlog.py; do
  install -o root -g root -m 0644 "$SRC_DIR/responder/$f" "$APP/$f"
done
install -o root -g root -m 0755 "$SRC_DIR/responder/parse_alerts.py" "$APP/parse_alerts.py"
ln -sfn "$APP/parse_alerts.py" /usr/local/bin/parse_alerts
install -o root -g root -m 0755 "$SRC_DIR/responder/uninstall.sh" "$APP/uninstall.sh"

# Bounded lab experiments and their cleanup
for f in run.sh workloads.sh stop-all.sh; do
  install -o root -g root -m 0755 "$SRC_DIR/experiments/$f" "$APP/experiments/$f"
done
# iperf3 server for the network experiments (client side runs on Windows)
install -o root -g root -m 0755 "$SRC_DIR/network/start-server.sh" "$APP/network/start-server.sh"

for service in webhook console; do
  sed "s/@RUN_USER@/$RUN_USER/g; s/@RUN_GROUP@/$RUN_GROUP/g" \
    "$SRC_DIR/responder/systemd/epl421-$service.service" \
    > "/etc/systemd/system/epl421-$service.service"
  chmod 0644 "/etc/systemd/system/epl421-$service.service"
done

# -----------------------------------------------------------------------------
# 9. Enable and (re)start everything
# -----------------------------------------------------------------------------
log 'Enabling and restarting services'
systemctl daemon-reload
SERVICES=(prometheus-node-exporter prometheus prometheus-alertmanager grafana-server
          epl421-webhook epl421-console)
systemctl enable "${SERVICES[@]}"
systemctl restart "${SERVICES[@]}"

# -----------------------------------------------------------------------------
# 10. Verification
# -----------------------------------------------------------------------------
log 'Verifying'
FAILED=0
wait_http() {   # wait_http <name> <url>
  local i
  for i in $(seq 1 30); do
    if curl -fsS -o /dev/null "$2" 2>/dev/null; then ok "$1  ($2)"; return 0; fi
    sleep 2
  done
  warn "$1 did not answer at $2"; FAILED=1
}
wait_http 'Node Exporter' http://127.0.0.1:9100/metrics
wait_http 'Prometheus'    http://127.0.0.1:9090/-/ready
wait_http 'Alertmanager'  http://127.0.0.1:9093/-/ready
wait_http 'Grafana'       http://127.0.0.1:3000/api/health
wait_http 'Webhook'       http://127.0.0.1:8085/health
wait_http 'Console'       http://127.0.0.1:8086/health

# Prometheus is scraping the exporter, has loaded the rules and found Alertmanager
for i in $(seq 1 15); do
  if curl -fsS -G http://127.0.0.1:9090/api/v1/query \
       --data-urlencode 'query=up{job="node_exporter"}' 2>/dev/null | grep -q '"1"\]'; then
    ok 'up{job="node_exporter"} == 1'; break
  fi
  if [[ $i == 15 ]]; then warn 'Prometheus is not scraping Node Exporter yet'; FAILED=1; fi
  sleep 2
done
curl -fsS http://127.0.0.1:9090/api/v1/rules 2>/dev/null | python3 -c '
import json, sys
groups = json.load(sys.stdin)["data"]["groups"]
rules = [r for g in groups for r in g["rules"]]
print("    \033[32mok\033[0m  rules loaded: %d recording, %d alerting" % (
    sum(r["type"] == "recording" for r in rules), sum(r["type"] == "alerting" for r in rules)))
' || { warn 'could not read the rule list'; FAILED=1; }
if curl -fsS http://127.0.0.1:9090/api/v1/alertmanagers 2>/dev/null | grep -q '9093'; then
  ok 'Prometheus -> Alertmanager connected'
else
  warn 'Alertmanager not discovered by Prometheus'; FAILED=1
fi

# Webhook and console must listen on loopback only
LISTEN=$(ss -lnt 2>/dev/null | awk '{print $4}' | grep -E ':(8085|8086)$' || true)
if [[ -z $LISTEN ]]; then
  warn 'could not list listening sockets for 8085/8086'; FAILED=1
elif grep -vq '^127\.0\.0\.1:' <<<"$LISTEN"; then
  warn "webhook/console listen on a non-loopback address: $LISTEN"; FAILED=1
else
  ok 'webhook :8085 and console :8086 bound to 127.0.0.1 only'
fi
for svc in prometheus prometheus-node-exporter prometheus-alertmanager grafana-server; do
  pid=$(systemctl show -p MainPID --value "$svc")
  if [[ -n $pid && $pid != 0 ]]; then ok "$svc nice=$(ps -o ni= -p "$pid" | tr -d ' ')"; fi
done

# -----------------------------------------------------------------------------
# Summary
# -----------------------------------------------------------------------------
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
cat <<EOF

=============================================================================
 EPL421 monitoring stack installed$(if ((FAILED)); then echo ' (with warnings, see above)'; fi)
=============================================================================
 Inside the VM                         From the Windows host (VirtualBox NAT)
   Prometheus   http://127.0.0.1:9090    http://127.0.0.1:9000  (9000 -> 9090)
   Grafana      http://${IP:-<vm-ip>}:3000     http://127.0.0.1:9001  (9001 -> 3000)
   Alertmanager http://127.0.0.1:9093    (not forwarded)
   Console      http://127.0.0.1:8086    ssh -N -L 9002:127.0.0.1:8086 -p 2222 ${RUN_USER}@127.0.0.1
                                         then http://127.0.0.1:9002

 Grafana login: admin / admin (you are asked to change it at first login).
 Dashboards: Dashboards > EPL421 (both provisioned automatically).

 Incident history: $DATA/{incidents,diagnostics,cleared}.jsonl
 CLI:              parse_alerts alerts | diagnostics | all

 Experiments (one at a time, disposable VM only):
   sudo bash $APP/experiments/run.sh {cpu|fork|memory|disk-space|disk-read|disk-write|exporter-down}
   sudo bash $APP/experiments/stop-all.sh
 Network experiments: bash $APP/network/start-server.sh   (then run the .ps1 on Windows)
=============================================================================
EOF
exit "$FAILED"
