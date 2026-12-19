#!/usr/bin/env bash
# Minimal install: Alertmanager webhook + read-only diagnostics + read-only web
# console + parse_alerts CLI. No useradd, no password, no firewall, no sudoers,
# no mitigation helper.
set -euo pipefail
[[ $EUID == 0 && -n ${SUDO_USER:-} && ${SUDO_USER} != root ]] || {
  echo 'Run from your existing Ubuntu login with: sudo bash install.sh' >&2; exit 1; }
SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
USER_NAME=$SUDO_USER
USER_GROUP=$(id -gn "$USER_NAME")
[[ $USER_NAME =~ ^[a-z_][a-z0-9_-]*$ ]] || { echo 'Unsafe username' >&2; exit 1; }
APP=/opt/epl421-alerts
DATA=/var/lib/epl421-responder

for f in receiver.py responder.py respondctl_web.py alertlog.py parse_alerts.py \
         systemd/epl421-webhook.service systemd/epl421-console.service; do
  [[ -f $SRC/$f ]] || { echo "Missing $f" >&2; exit 1; }
done

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y python3 sysstat stress-ng iperf3 fio

# Remove the mitigation pieces of the earlier version, if present.
rm -f /etc/sudoers.d/epl421-actions /usr/local/sbin/epl421-safe-action

install -d -o root -g root -m 0755 "$APP"
install -d -o root -g root -m 0700 /var/tmp/epl421-lab
install -d -o "$USER_NAME" -g "$USER_GROUP" -m 0700 "$DATA"
for name in incidents diagnostics cleared; do
  file=$DATA/$name.jsonl
  touch "$file"
  chown "$USER_NAME:$USER_GROUP" "$file"
  chmod 0600 "$file"
done

# Application files are root-owned so the service account cannot modify them.
for f in receiver.py responder.py respondctl_web.py alertlog.py; do
  install -o root -g root -m 0644 "$SRC/$f" "$APP/$f"
done
install -o root -g root -m 0755 "$SRC/parse_alerts.py" "$APP/parse_alerts.py"
ln -sfn "$APP/parse_alerts.py" /usr/local/bin/parse_alerts

# Experiment scripts are optional; install whichever are present.
if [[ -d $SRC/experiments ]]; then
  install -d -o root -g root -m 0755 "$APP/experiments"
  shopt -s nullglob
  for f in "$SRC"/experiments/*.sh; do
    install -o root -g root -m 0755 "$f" "$APP/experiments/$(basename "$f")"
  done
  shopt -u nullglob
fi

for service in webhook console; do
  sed "s/@RUN_USER@/$USER_NAME/g; s/@RUN_GROUP@/$USER_GROUP/g" \
    "$SRC/systemd/epl421-$service.service" > "/etc/systemd/system/epl421-$service.service"
done
systemctl daemon-reload
systemctl enable epl421-webhook.service epl421-console.service
systemctl restart epl421-webhook.service epl421-console.service

cat <<EOF
Installed as your EXISTING Ubuntu user: $USER_NAME (no new account, no sudo rules).
Webhook: http://127.0.0.1:8085/alerts
Console: http://127.0.0.1:8086/ (inside VM or via SSH -L tunnel)
CLI:     parse_alerts alerts | diagnostics | all   (parse_alerts -h for filters)
Logs:    $DATA/{incidents,diagnostics,cleared}.jsonl
Check:   sudo systemctl status epl421-webhook epl421-console
EOF
