# EPL421 — Incident responder (read-only)

**Only:** Alertmanager webhook → persistent incident JSONL → read-only responder → persistent diagnostic JSONL → **read-only** localhost console and a **`parse_alerts` CLI** for browsing and filtering both logs. Ubuntu VM experiments included.

**No** mitigation buttons, sudoers rules, root helper, new users, passwords/login pages, `nftables`, IP-blocking, Flask or pip packages. Standard-library Python and two systemd services **running as your current Ubuntu account**. This is a **coursework lab**, not a production security controller.

## 1. Install

The responder is installed by the project installer in the top folder of the zip, together with the monitoring stack:

```bash
sudo bash setup.sh
```

`install.sh` in this folder installs **only** the responder (for a machine that already runs Prometheus and Alertmanager). Run it from your **ordinary Ubuntu account** (not an already-root shell):

```bash
cd src/responder
sudo bash install.sh
```

Both install `python3`, `sysstat`, `stress-ng`, `iperf3` and `fio`, copy the application to `/opt/epl421-alerts` (root-owned), link `/usr/local/bin/parse_alerts`, set up `/var/lib/epl421-responder` (owned by your account, mode 0700) and start two systemd units. Existing JSONL history is preserved.

```bash
sudo systemctl status epl421-webhook epl421-console --no-pager
curl -s http://127.0.0.1:8085/health
curl -s http://127.0.0.1:8086/health
sudo ss -lntp | grep -E ':(8085|8086)\b'     # both must be on 127.0.0.1 only
```

## 2. Alertmanager integration

```yaml
receivers:
  - name: incident-webhook
    webhook_configs:
      - url: http://127.0.0.1:8085/alerts
        send_resolved: true
```

Point the route (or a child route) to `incident-webhook`, keep `send_resolved: true` so incidents move to *resolved*, validate with `sudo amtool check-config /etc/prometheus/alertmanager.yml` and restart `prometheus-alertmanager`.

## 3. Web console

Inside the VM: `http://127.0.0.1:8086`. From the Windows host, use an SSH tunnel (VirtualBox NAT rule host `127.0.0.1:2222` → guest `22`):

```bash
ssh -N -L 9002:127.0.0.1:8086 -p 2222 YOUR_UBUNTU_USER@127.0.0.1
```

then open `http://127.0.0.1:9002`.

The page shows one card per **incident** (one firing episode, with repeated notifications folded together and the newest one setting its status), with times, duration, labels/annotations and the responder's diagnostic output. Filters:

| Filter | Values |
|---|---|
| Status tabs | All / Firing / Resolved (with counts) |
| Severity, Category | taken from the labels seen in the log |
| Time | last 15 min, 1 h, 6 h, 24 h, 7 d, any |
| Search | free text across labels and annotations |
| Show | 25 / 50 / 100 / 250 cards |
| Auto-refresh | off / 15 / 30 / 60 s |

Filters live in the URL, so a view such as `/?status=firing&severity=critical&refresh=30` can be bookmarked.

Two buttons write to the logs (never to Prometheus or Alertmanager):

- **Resolve** (on each firing incident) appends a `resolved` line marked `"source": "manual"` to `incidents.jsonl`; the card shows *resolved manually*. If the alert is really still firing, Alertmanager's next repeat (every 1 min with your config) sets it back to firing.
- **Clear resolved** (next to Apply/Reset) hides every resolved incident by recording it in `cleared.jsonl`. `incidents.jsonl` is not changed. Tick **Show cleared** to see them again. A cleared incident reappears if it fires again.

Both are POST forms protected by a per-process CSRF token and a same-origin check. After a console restart, reload the page before clicking.

## 4. `parse_alerts` CLI

```bash
parse_alerts alerts          # incidents (default view)
parse_alerts diagnostics     # responder snapshots
parse_alerts all             # incidents with their diagnostics underneath
```

Run it as your own user (you own the logs) or with `sudo`.

| Option | Meaning |
|---|---|
| `-s, --status firing\|resolved` | latest state of the incident |
| `--severity critical,warning` | exact match; comma = any of |
| `-c, --category cpu,disk_read` | exact match; comma = any of |
| `-n, --name TEXT` | alertname contains TEXT |
| `-i, --instance TEXT` | instance contains TEXT |
| `-q, --search TEXT` | free text (labels, annotations, diagnostic output) |
| `--since 30m\|6h\|2d\|1w\|2026-11-13T10:00` | last activity at/after (UTC) |
| `--until ...` | last activity at/before |
| `--id 3f9a1c2e` | one incident (id shown in `[brackets]`) |
| `--show-cleared` | include incidents hidden with *Clear resolved* |
| `-l, --limit N` | default 20, `0` = all |
| `--reverse` | oldest first |
| `--raw` | every notification line instead of one entry per episode |
| `--full` / `--brief` / `--lines N` | diagnostic output: all / none / N lines per command (default 12) |
| `-v, --verbose` | all labels and annotations |
| `--json` | JSON lines, e.g. `parse_alerts alerts --json \| jq .` |
| `--local` | local time instead of UTC |
| `--color` / `--no-color` | force or disable colours (`NO_COLOR` is honoured) |

Examples:

```bash
parse_alerts alerts -s firing
parse_alerts alerts --severity critical --since 6h
parse_alerts diagnostics -c cpu --full
parse_alerts all --id 3f9a1c2e --full
parse_alerts all --color | less -R
```

## 5. What each file does

- **`receiver.py`** (127.0.0.1:8085): Alertmanager `POST /alerts` → one JSONL line per alert in `incidents.jsonl`; hands firing alerts to the responder.
- **`responder.py`**: one background worker runs fixed **read-only** commands per `category` and writes the outputs plus a generic recommendation to `diagnostics.jsonl`.
- **`alertlog.py`**: shared read-only parser: reads the JSONL safely (newest ~8 MB, bad lines skipped), groups notifications into incidents, joins diagnostics, applies filters.
- **`respondctl_web.py`** (127.0.0.1:8086): HTML console built on `alertlog.py`, with Resolve and Clear resolved.
- **`parse_alerts.py`** (`/usr/local/bin/parse_alerts`): terminal viewer built on `alertlog.py`.
- **`experiments/*.sh`**: bounded lab workloads (`run.sh`) and cleanup (`stop-all.sh`).
- **`uninstall.sh`**: removes this version; keeps the JSONL unless `--delete-logs`.

Persistent files in `/var/lib/epl421-responder/`: `incidents.jsonl`, `diagnostics.jsonl`, `cleared.jsonl`.

## 6. Smoke test without resource pressure

```bash
curl -s -X POST http://127.0.0.1:8085/alerts \
  -H 'Content-Type: application/json' \
  -d '{"alerts":[{"status":"firing","fingerprint":"demo-1","startsAt":"2026-11-12T12:00:00Z","labels":{"alertname":"HighCPUUsage","category":"cpu","severity":"warning","service":"ubuntu-server","instance":"localhost:9100"},"annotations":{"summary":"Synthetic CPU event"}}]}'
sleep 2
parse_alerts all --id "$(parse_alerts alerts -n HighCPU --json -l 1 | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')"
```

Send the same payload with `"status":"resolved"` and an `endsAt` to watch it move to *resolved*.

## 7. Ubuntu experiments

**Use a disposable VirtualBox snapshot.** Do not run these on a production server. One experiment at a time.

```bash
sudo bash /opt/epl421-alerts/experiments/run.sh cpu          # or memory, disk-space, disk-read,
                                                             # disk-write, fork, exporter-down
sudo bash /opt/epl421-alerts/experiments/stop-all.sh         # stop everything early / clean up
```

Every test stops itself after **10 minutes** (`DURATION=30..600` to change; disk-space needs at least 360 s).

- `cpu`: stress-ng, **2 compute-only workers per core** (`matrixprod`, 100% load): 8 workers on the 4-vCPU VM.
- `fork`: bounded process-spawn pressure (`TasksMax`), not a fork bomb.
- `memory`: reads total and available RAM and allocates enough to reach **~70% in use**, then holds it without churning. It cannot swap and is the first process the OOM killer picks. 70% is above the 65% `HighMemoryUsage` threshold (fires after 2 min) and below the 80% critical one.
- `disk-space`: `fallocate` file in `/var/tmp/epl421-lab` up to 82% (or `DISK_TARGET_PERCENT=91`), with a protective reserve.
- `disk-read` / `disk-write`: **fio, one 4 GiB file, 16 MiB blocks, direct I/O, libaio, iodepth 64, not rate-limited**. On the project VM it reached ~278 MB/s (read) and ~297 MB/s (write), so `CriticalDiskRead` / `CriticalDiskWrite` (> 200 MB/s for 30 s) fire after ~1 min (the `rate()` window) + 30 s; the warning (> 150 MB/s) is muted by inhibition while the critical one fires. Keep at least 5 GiB free for the 4 GiB test file. A slower disk may reach only the warning.
- `exporter-down`: stops Node Exporter for 50 s, then restores it.

Workflow: run test → Prometheus shows Firing → Alertmanager calls the webhook → `parse_alerts all -s firing` (or the console) shows the incident and diagnostic → wait for auto-stop or run `stop-all.sh` → the incident turns *resolved* and Grafana shows recovery.

Network tests are not part of `run.sh`: see `src/network/README.md` (iperf3 server on the VM, PowerShell client on Windows).

## 8. Logs, troubleshooting, removal

```bash
sudo journalctl -u epl421-webhook -n 50 --no-pager
sudo journalctl -u epl421-console -n 50 --no-pager
parse_alerts alerts --raw --since 1h       # exactly what arrived from Alertmanager
```

- No incidents? Check Alertmanager routing to `127.0.0.1:8085/alerts` and that an alert is firing in Prometheus.
- No diagnostic? Check the `category` label matches one the responder knows.
- Stuck on *firing*? The resolved notification never arrived (e.g. `send_resolved` off, or the webhook was down at that moment). Check Prometheus for the alert's real state.

```bash
sudo bash /opt/epl421-alerts/uninstall.sh                # keeps JSONL
sudo bash /opt/epl421-alerts/uninstall.sh --delete-logs  # also deletes history (irreversible)
```

**Security boundary:** no web login. Both services MUST stay on `127.0.0.1` inside the VM and be reached only locally or through an authenticated SSH tunnel. The console and CLI are read-only and need no privileges beyond reading the log directory.
