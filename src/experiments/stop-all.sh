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
