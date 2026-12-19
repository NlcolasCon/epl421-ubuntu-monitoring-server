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
