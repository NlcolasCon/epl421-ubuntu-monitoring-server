#!/usr/bin/env bash
# Run only on the disposable Ubuntu VM. Start controlled transient systemd units.
# Sized for the 4-vCPU / 4 GB VM.
set -euo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR=/var/tmp/epl421-lab
DURATION=${DURATION:-600}      # every test stops itself after 10 minutes
MEM_TARGET_PERCENT=70          # memory test aims for 70% of RAM in use
# Disk tests: total rate across all fio jobs, in bytes/s (decimal MB).
# 630 MB/s sits ~50 MB/s above the HighDisk* warning thresholds (~573-581 MB/s)
# and ~50 MB/s below the critical ones (~680-690 MB/s): warning only.
DISK_RATE=200000000
FIO_JOBS=4

usage() {
  cat <<'HELP'
Usage: sudo bash run.sh {cpu|memory|disk-space|disk-read|disk-write|exporter-down|fork}

Safeguards:
 - CPU, RAM, IO and process-count tests use named systemd units.
 - Tests stop automatically after 10 minutes (DURATION=30..600 to change);
   stop everything early with: sudo bash stop-all.sh
 - CPU test: 2 compute-only workers per core.
 - Memory test allocates up to 70% RAM in use, holds it without churning,
   cannot swap, and is the first thing the kernel kills.
 - Disk read/write tests: fio, 4 jobs, direct I/O, capped at 200 MB/s total,
   on lab files in /var/tmp/epl421-lab that are removed afterwards.
 - Disk-space test writes only /var/tmp/epl421-lab/diskfill.bin and cleans up.
 - Exporter-down restores the service after 50 seconds even if interrupted.
 - Do NOT run these on a real production server.
HELP
}

[[ $# == 1 ]] || { usage; exit 2; }
TEST=$1
[[ $DURATION =~ ^[0-9]+$ ]] && ((DURATION >= 30 && DURATION <= 600)) || { echo "DURATION must be 30..600 seconds" >&2; exit 2; }
(( EUID == 0 )) || { echo "Use sudo" >&2; exit 2; }
mkdir -p "$LAB_DIR"
chmod 700 "$LAB_DIR"

start_unit() {
  local unit=$1; shift
  # --collect makes transient units garbage-collectible when finished.
  if systemctl is-active --quiet "${unit}.service"; then
    echo "${unit}.service already running. Stop it before starting a new experiment." >&2
    exit 1
  fi
  systemd-run --unit="$unit" --collect --property="RuntimeMaxSec=$((DURATION+40))" "$@"
  echo "Started ${unit}.service. View via: journalctl -u ${unit}.service -f"
  echo "Containment: sudo systemctl stop ${unit}.service"
}

need_fio() {
  command -v fio >/dev/null || { echo "fio is not installed: sudo apt install fio" >&2; exit 1; }
}

need_free_space() {
  # fio uses FIO_JOBS x 256 MiB = 1 GiB of lab files; keep at least 1 GiB more free.
  local avail
  read -r _ _ avail < <(df -B1 --output=size,used,avail / | tail -n1)
  ((avail > 2147483648)) || { echo "Need >2 GiB free on / for this test" >&2; exit 1; }
}

case "$TEST" in
  cpu)
    CORES=$(nproc)
    WORKERS=$((CORES * 2))
    echo "Starting ${WORKERS} compute workers on ${CORES} cores."
    start_unit epl421-cpu-test \
      --property=TasksMax=96 \
      --property=MemoryMax=768M \
      /usr/bin/stress-ng --cpu "$WORKERS" --cpu-method matrixprod --cpu-load 100 \
        --timeout "${DURATION}s" --metrics-brief
    echo "Example: compilation / runaway calculations. Watch host:cpu_usage:percent"
    ;;
  fork)
    # Bounded fork pressure; NOT an unbounded fork bomb.
    start_unit epl421-fork-test \
      --property=TasksMax=48 \
      --property=MemoryMax=768M \
      /usr/bin/stress-ng --fork 4 --timeout "${DURATION}s" --metrics-brief
    echo "Controlled process-spawn storm. Cgroup TasksMax prevents uncontrolled forks."
    ;;
  memory)
    TOTAL_MB=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo)
    AVAIL_MB=$(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo)
    USED_MB=$((TOTAL_MB - AVAIL_MB))
    TARGET_MB=$((TOTAL_MB * MEM_TARGET_PERCENT / 100))
    ALLOC_MB=$((TARGET_MB - USED_MB))
    echo "Total ${TOTAL_MB} MiB, available ${AVAIL_MB} MiB, used ${USED_MB} MiB ($((USED_MB * 100 / TOTAL_MB))%)."
    ((ALLOC_MB >= 32)) || { echo "Already at or above ${MEM_TARGET_PERCENT}%; nothing to add" >&2; exit 1; }
    echo "Allocating ${ALLOC_MB} MiB to reach ~${MEM_TARGET_PERCENT}% (${TARGET_MB} MiB in use)."
    start_unit epl421-memory-test \
      --property=TasksMax=8 \
      --property="MemoryMax=$((ALLOC_MB + 64))M" \
      --property=MemorySwapMax=0 \
      --property=OOMScoreAdjust=1000 \
      /usr/bin/stress-ng --vm 1 --vm-bytes "${ALLOC_MB}M" --vm-keep --vm-hang 0 \
        --timeout "${DURATION}s" --metrics-brief
    echo "Example: memory leak / oversized cache. Watch host:memory_usage:percent"
    ;;
  disk-space)
    # Hold beyond the HighDiskUsage alert's 5-minute pending period.
    if ((DURATION < 360)); then
      echo "Disk-space test requires >=360s for HighDiskUsage (for: 5m). Setting DURATION=360."
      DURATION=360
    fi
    # Choose 82% by default. A target of 91% is an OPTIONAL, higher-risk
    # exercise on a disposable VM with a snapshot, never a production server.
    DISK_TARGET_PERCENT=${DISK_TARGET_PERCENT:-82}
    if [[ ! $DISK_TARGET_PERCENT =~ ^(82|91)$ ]]; then
      echo "DISK_TARGET_PERCENT must be 82 or 91" >&2; exit 2
    fi
    read -r SIZE USED AVAIL < <(df -B1 --output=size,used,avail / | tail -n1)
    TARGET=$((SIZE * DISK_TARGET_PERCENT / 100))
    BYTES=$((TARGET - USED))
    # Reserve >=6% of filesystem and at least 1 GiB. Lab-only, and only
    # on ext4 or another filesystem that supports fallocate.
    MIN_RESERVE=$((SIZE * 6 / 100))
    ((MIN_RESERVE < 1073741824)) && MIN_RESERVE=1073741824
    ((BYTES > 0)) || { echo "Already >= target; refusing to add data" >&2; exit 1; }
    ((AVAIL - BYTES >= MIN_RESERVE)) || {
      echo "Insufficient headroom: need at least ${MIN_RESERVE} bytes remaining" >&2
      exit 1
    }
    echo "Allocating $((BYTES / 1048576)) MiB for a ${DURATION}s hold (goal ~${DISK_TARGET_PERCENT}%)."
    start_unit epl421-disk-space-test \
      --property=TasksMax=48 \
      /bin/bash "$BASE_DIR/workloads.sh" disk-space "$LAB_DIR" "$DURATION" "$BYTES"
    echo "Watch host:disk_usage:percent. Stop unit or wait for cleanup."
    ;;
  disk-read|disk-write)
    need_fio; need_free_space
    echo "Target: $((DISK_RATE / 1000000)) MB/s total over ${FIO_JOBS} fio jobs (warning level)."
    start_unit "epl421-${TEST}-test" \
      --property=TasksMax=48 \
      /bin/bash "$BASE_DIR/workloads.sh" "$TEST" "$LAB_DIR" "$DURATION" "$DISK_RATE" "$FIO_JOBS"
    if [[ $TEST == disk-read ]]; then
      echo "Example: repeated bulk data scan. Watch host:disk_read:bytes_per_second"
    else
      echo "Example: persistent logging / bulk ingestion. Watch host:disk_write:bytes_per_second"
    fi
    echo "The warning alert needs ~1 min (rate window) + 2 min (for:) above threshold."
    ;;
  exporter-down)
    # Graceful restoration for INT/TERM/normal exit.
    restore() { systemctl start prometheus-node-exporter.service || true; }
    trap restore EXIT INT TERM
    echo "Stopping Node Exporter for 50 seconds; target should become DOWN."
    systemctl stop prometheus-node-exporter.service
    sleep 50
    echo "Restoring exporter."
    ;;
  *) usage; exit 2;;
esac
