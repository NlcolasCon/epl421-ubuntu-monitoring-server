# EPL421 — Ubuntu Server Monitoring: build and run instructions

> Group project for EPL421, University of Cyprus (Assignment 5). Licensed under MIT (see `LICENSE`).

Prometheus + Node Exporter + Alertmanager + Grafana, with a persistent incident webhook, a read-only diagnostic responder, a local incident console, a `parse_alerts` CLI and bounded lab experiments.

**Nothing needs compiling.** The project is Python 3 (standard library only), Bash, PowerShell and configuration files. One script installs and configures everything on a fresh Ubuntu Server.

---

## 1. Contents

```
EPL421_Ubuntu_Monitoring_Server/
├── setup.sh                  installation script; uses the files in src/
├── setup_all_in_one.sh       same installer with every server-side file embedded (standalone)
├── README.md                 this file
└── src/
    ├── responder/
    │   ├── receiver.py           webhook: Alertmanager POST /alerts -> incidents.jsonl (127.0.0.1:8085)
    │   ├── responder.py          background worker: fixed read-only diagnostics -> diagnostics.jsonl
    │   ├── alertlog.py           shared JSONL parser (groups notifications into incidents)
    │   ├── respondctl_web.py     incident console (127.0.0.1:8086)
    │   ├── parse_alerts.py       terminal viewer (installed as /usr/local/bin/parse_alerts)
    │   ├── systemd/              epl421-webhook.service, epl421-console.service
    │   ├── uninstall.sh          removes the responder (keeps the JSONL history unless --delete-logs)
    │   ├── install.sh            responder-only installer (setup.sh already does this)
    │   └── README.md             responder documentation (console, parse_alerts options)
    ├── experiments/
    │   ├── run.sh                starts one bounded experiment as a transient systemd unit
    │   ├── workloads.sh          disk-space / disk-read / disk-write workloads
    │   └── stop-all.sh           stops every experiment, removes test files, restarts Node Exporter
    ├── network/
    │   ├── start-server.sh       iperf3 server on the VM (port 5201)
    │   ├── network-receive.ps1   Windows client: Windows -> VM traffic
    │   ├── network-transmit.ps1  Windows client: VM -> Windows traffic (iperf3 -R)
    │   └── README.md
    └── grafana/
        ├── EPL421_Ubuntu_Server_Monitoring.json   resource dashboard
        └── EPL421_Operations_Center_Clean.json    alerts overview dashboard
```

`setup.sh` and `setup_all_in_one.sh` run exactly the same steps; the second one simply carries the files of `src/` inside it (the Windows `.ps1` scripts and documentation are only in `src/`).

## 2. Requirements

| Item | Value used in the project |
|---|---|
| Hypervisor | VirtualBox, NAT network adapter |
| Guest OS | Ubuntu Server (we used the current release, codename *resolute*) |
| VM size | 4 vCPU, 4 GB RAM, 25 GB NVMe SSD |
| Network | Internet access during installation (Ubuntu archive and `apt.grafana.com`) |
| Account | your normal Ubuntu user with `sudo` rights (the responder services run as this user) |
| SSH | `openssh-server` on the VM, needed only for the console tunnel (`sudo apt install openssh-server` if you did not select it during Ubuntu installation) |
| Windows host | browser; `iperf3.exe` on `PATH` for the network experiments |

Use a disposable VM (take a VirtualBox snapshot). The experiments deliberately load the machine.

## 3. Install

Run from your **normal** account, not from a root shell (the script refuses otherwise).

**Option A: zip (script + sources)**

```bash
unzip EPL421_Ubuntu_Monitoring_Server.zip
cd EPL421_Ubuntu_Monitoring_Server
sudo bash setup.sh
```

**Option B: one file**

```bash
sudo bash setup_all_in_one.sh
```

Installation takes a few minutes. At the end the script checks every component and prints the addresses. It exits with status 0 when all checks pass and 1 when any check printed a `!!` warning. Running it again is safe: it rewrites the configuration and restarts the services; the incident history is kept.

### What the script does

1. Checks it was started with `sudo` from a normal user.
2. Installs `prometheus`, `prometheus-node-exporter`, `prometheus-alertmanager`, `python3`, `sysstat` (iostat/pidstat), `stress-ng`, `iperf3`, `fio` and helpers.
3. Adds Grafana's signed APT repository and installs Grafana OSS.
4. Finds the physical disk holding `/` (e.g. `sda`, `nvme0n1`, `vda`; falls back to `sda`) for the disk I/O rules.
5. Writes `/etc/prometheus/prometheus.yml` (5 s scrape and evaluation, rule files, Alertmanager target, Node Exporter job), `/etc/prometheus/rules/monitoring.yml` (7 recording rules) and `/etc/prometheus/rules/alerts.yml` (16 alert rules); validates them with `promtool`.
6. Writes `/etc/prometheus/alertmanager.yml` (grouping, webhook receiver, inhibition); validates it with `amtool`. The packaged originals are kept as `*.epl421-orig`.
7. Adds systemd drop-ins: `Nice=-10` for Prometheus, Node Exporter, Alertmanager and Grafana (so stress tests do not starve monitoring), and makes Grafana listen on `0.0.0.0:3000`.
8. Provisions Grafana: data sources `Prometheus-VM1` (http://localhost:9090, 5 s interval, Prometheus-managed alert rules visible in Grafana) and `Prometheus-Alertmanager` (http://localhost:9093), and both dashboards in the folder **EPL421**.
9. Installs the responder as `install.sh` did: code in `/opt/epl421-alerts` (root-owned), history in `/var/lib/epl421-responder` (mode 0700, your user), `parse_alerts` CLI, experiments in `/opt/epl421-alerts/experiments`, `start-server.sh` in `/opt/epl421-alerts/network`, services `epl421-webhook` and `epl421-console`.
10. Enables and restarts all services and verifies them: HTTP health of each component, Node Exporter scraped (`up == 1`), rules loaded, Alertmanager connected, webhook/console bound to `127.0.0.1`, Nice values.

## 4. VirtualBox port forwarding (on the Windows host)

Settings → Network → Adapter 1 (NAT) → Advanced → Port Forwarding, or with the VM powered off:

```
VBoxManage modifyvm "<VM name>" --natpf1 "prometheus,tcp,127.0.0.1,9000,,9090"
VBoxManage modifyvm "<VM name>" --natpf1 "grafana,tcp,127.0.0.1,9001,,3000"
VBoxManage modifyvm "<VM name>" --natpf1 "ssh,tcp,127.0.0.1,2222,,22"
VBoxManage modifyvm "<VM name>" --natpf1 "iperf3,tcp,127.0.0.1,9003,,5201"
```

| Host | Guest | Service |
|---|---|---|
| 127.0.0.1:9000 | 9090 | Prometheus UI |
| 127.0.0.1:9001 | 3000 | Grafana |
| 127.0.0.1:2222 | 22 | SSH (also carries the console tunnel) |
| 127.0.0.1:9003 | 5201 | iperf3 test server |

The webhook (8085), console (8086) and Alertmanager (9093) are deliberately not forwarded.

## 5. Using it

| What | Where |
|---|---|
| Prometheus | http://127.0.0.1:9000 from Windows (http://127.0.0.1:9090 inside the VM) |
| Grafana | http://127.0.0.1:9001 from Windows. Login `admin` / `admin`; Grafana asks for a new password at first login. Dashboards → EPL421 |
| Incident console | on Windows: `ssh -N -L 9002:127.0.0.1:8086 -p 2222 <user>@127.0.0.1`, then http://127.0.0.1:9002 |
| CLI | `parse_alerts alerts`, `parse_alerts diagnostics`, `parse_alerts all -s firing` (`parse_alerts -h` for filters) |
| History | `/var/lib/epl421-responder/incidents.jsonl`, `diagnostics.jsonl`, `cleared.jsonl` |

Quick check without any load (synthetic alert straight to the webhook):

```bash
curl -s -X POST http://127.0.0.1:8085/alerts -H 'Content-Type: application/json' \
  -d '{"alerts":[{"status":"firing","fingerprint":"demo-1","startsAt":"2026-11-12T12:00:00Z","labels":{"alertname":"HighCPUUsage","category":"cpu","severity":"warning","service":"ubuntu-server","instance":"localhost:9100"},"annotations":{"summary":"Synthetic CPU event"}}]}'
sleep 2; parse_alerts all
```

## 6. Experiments

One at a time, on a disposable VM:

```bash
sudo bash /opt/epl421-alerts/experiments/run.sh cpu            # or: fork, memory, disk-space,
                                                               #     disk-read, disk-write, exporter-down
sudo bash /opt/epl421-alerts/experiments/stop-all.sh           # stop everything / clean up
```

Each test stops itself after 10 minutes (`sudo DURATION=120 bash /opt/epl421-alerts/experiments/run.sh cpu` to change, 30..600 s; disk-space needs at least 360 s because `HighDiskUsage` has `for: 5m`). Watch Grafana, the Prometheus Alerts page and the console: the alert goes Pending, then Firing, the console shows the incident with its diagnostics, and it turns Resolved after the test stops.

| Test | Stimulus | Expected alert |
|---|---|---|
| cpu | stress-ng, 2 compute workers per core | CPU > 80 % (2 min) / > 95 % (30 s) |
| fork | stress-ng --fork 4, TasksMax=48 (bounded) | CPU rules |
| memory | stress-ng to ~70 % RAM, no swap | memory > 65 % (2 min) |
| disk-space | fallocate to ~82 % of / (`DISK_TARGET_PERCENT=91` optional) | filesystem > 80 % (5 min) |
| disk-read / disk-write | fio, direct I/O, one 4 GiB file, not rate-limited (keep at least 5 GiB free for the 4 GiB test file) | > 200 MB/s (30 s) on our VM (~278 / ~297 MB/s); > 150 MB/s (2 min) on a slower disk |
| exporter-down | stops Node Exporter for 50 s | `NodeExporterDown` (up == 0 for 15 s) |

**Network experiments** (client on Windows):

```bash
# on the VM, keep it running
bash /opt/epl421-alerts/network/start-server.sh
```
```powershell
# on Windows, in the src\network folder of the unzipped project
powershell -ExecutionPolicy Bypass -File .\network-receive.ps1      # Windows -> VM, 180 s, 4 streams
powershell -ExecutionPolicy Bypass -File .\network-transmit.ps1     # VM -> Windows (iperf3 -R)
powershell -ExecutionPolicy Bypass -File .\network-receive.ps1 -Duration 240 -Streams 4
```
`-ExecutionPolicy Bypass` is needed because Windows blocks `.ps1` scripts by default (and files extracted from a downloaded zip); it applies to that one command only.
Results are saved as JSON in `results\` next to the scripts.

## 7. Thresholds and re-calibration

Network thresholds are 80 % / 95 % of the measured iperf3 throughput (receive 173 Mbit/s, transmit 156 Mbit/s; bytes/s = Mbit/s × 1,000,000 ÷ 8). Disk I/O thresholds (150 / 200 MB/s) were set conservatively below the fio benchmark (227 MiB/s). On different hardware, re-measure and edit `/etc/prometheus/rules/alerts.yml` (or the here-document in `setup.sh`):

```bash
fio --name=disk_write --filename=/var/tmp/epl421-benchmark.dat --size=512M --rw=write \
    --bs=1M --direct=1 --ioengine=libaio --iodepth=8 --runtime=30 --time_based --group_reporting
fio --name=disk_read  --filename=/var/tmp/epl421-benchmark.dat --size=512M --rw=read \
    --bs=1M --direct=1 --ioengine=libaio --iodepth=8 --runtime=30 --time_based --readonly --group_reporting
rm -f /var/tmp/epl421-benchmark.dat
# network: iperf3 -s -p 5201 on the VM; on Windows: iperf3.exe -c 127.0.0.1 -p 9003 -t 30 -P 4 [-R]
```

After editing any configuration:

```bash
sudo promtool check config /etc/prometheus/prometheus.yml
sudo promtool check rules /etc/prometheus/rules/*.yml
sudo amtool check-config /etc/prometheus/alertmanager.yml
sudo systemctl restart prometheus prometheus-alertmanager
```

## 8. Files the installer creates

| Path | Purpose |
|---|---|
| `/etc/prometheus/prometheus.yml` | scrape/evaluation intervals, rule files, Alertmanager, Node Exporter job |
| `/etc/prometheus/rules/monitoring.yml` | recording rules (`host:cpu_usage:percent`, …) |
| `/etc/prometheus/rules/alerts.yml` | 16 alert rules, group `critical_server_resources` |
| `/etc/prometheus/alertmanager.yml` | routing to the webhook, grouping, inhibition |
| `/etc/systemd/system/<service>.service.d/epl421-priority.conf` | `Nice=-10` for the four monitoring services |
| `/etc/systemd/system/grafana-server.service.d/epl421-listen.conf` | Grafana listens on 0.0.0.0:3000 |
| `/etc/grafana/provisioning/datasources/epl421.yaml` | Grafana data sources |
| `/etc/grafana/provisioning/dashboards/epl421.yaml`, `/var/lib/grafana/dashboards/epl421/` | dashboards |
| `/etc/systemd/system/epl421-webhook.service`, `epl421-console.service` | responder services |
| `/opt/epl421-alerts/` | responder code, experiments, `start-server.sh`, `uninstall.sh` |
| `/var/lib/epl421-responder/` | persistent JSONL history |

## 9. Uninstall

```bash
sudo bash /opt/epl421-alerts/uninstall.sh                # responder; keeps the JSONL history
sudo bash /opt/epl421-alerts/uninstall.sh --delete-logs  # also deletes the history
# monitoring stack (optional)
sudo apt purge prometheus prometheus-node-exporter prometheus-alertmanager grafana
sudo rm -rf /etc/systemd/system/{prometheus,prometheus-node-exporter,prometheus-alertmanager,grafana-server}.service.d
sudo systemctl daemon-reload
```

## 10. Troubleshooting

| Symptom | Check |
|---|---|
| A service is not running | `systemctl status <service>`, `journalctl -u <service> -n 50` |
| No incidents in the console | Prometheus Alerts page shows Firing? `curl -s localhost:9090/api/v1/alertmanagers`; `journalctl -u epl421-webhook` |
| No diagnostic on a card | the alert's `category` label must be one the responder knows |
| Disk I/O graphs stay at 0 | `grep device= /etc/prometheus/rules/monitoring.yml` must name the real disk (`lsblk`) |
| Grafana panels show "No data" | data source Prometheus-VM1 → Save & test; Prometheus target `up` |
| Console unreachable from Windows | SSH tunnel running? port forward 2222 → 22? `openssh-server` installed? |

## 11. Notes on the setup

These are the places where the script automates or slightly differs from the manual steps we did:

- Alert rules are in `/etc/prometheus/rules/alerts.yml` (the file our Prometheus loaded).
- Grafana's listen address is set through a systemd drop-in (`GF_SERVER_*` variables) instead of editing `grafana.ini`; the effect is the same.
- Grafana data sources and dashboards are provisioned from files instead of imported through the UI.
- The disk device in the I/O recording rules is detected automatically instead of fixed to `sda`.
- The monitoring services get `Nice=-10` through drop-ins named `epl421-priority.conf`.
