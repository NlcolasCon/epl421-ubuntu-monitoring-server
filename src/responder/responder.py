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
