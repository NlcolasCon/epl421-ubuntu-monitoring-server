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
