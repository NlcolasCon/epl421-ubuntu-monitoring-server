#!/usr/bin/env bash
# =============================================================================
# EPL421 Systems Programming - Ubuntu Server Monitoring
# Complete setup on a fresh Ubuntu Server:
#   Prometheus + Node Exporter + Alertmanager + Grafana (provisioned)
#   + incident webhook / read-only responder / console / parse_alerts CLI
#   + bounded lab experiments + iperf3 test server script
#   + higher scheduling priority (Nice=-10) for the monitoring services
#
# Usage (from your normal Ubuntu account, NOT a root shell):
#   sudo bash setup.sh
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
  die 'Run from your normal Ubuntu login with: sudo bash setup.sh'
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

# @@EMBED_SOURCES@@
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
