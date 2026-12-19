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
