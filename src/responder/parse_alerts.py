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
