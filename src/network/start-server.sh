#!/usr/bin/env bash
set -euo pipefail
command -v iperf3 >/dev/null || { echo 'Install with: sudo apt install iperf3'; exit 1; }
echo 'Starting Ubuntu iperf3 server on TCP port 5201.'
echo 'VirtualBox NAT forward: host 127.0.0.1:9003 -> guest :5201'
echo 'Press Ctrl+C to stop the server.'
exec iperf3 -s -p 5201
