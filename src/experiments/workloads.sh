#!/usr/bin/env bash
# Only invoked by run.sh via named systemd transient units.
set -euo pipefail
TEST=$1
DIR=$2
DURATION=$3
BYTES=$4        # disk-space: bytes to allocate; disk-read/write: total bytes/s
JOBS=${5:-4}    # disk-read/write: number of parallel fio jobs
mkdir -p "$DIR"

# fio: one 256 MiB file per job, direct I/O, 1M blocks, iodepth 8 per job.
# --rate is per job, so the total is split evenly across the jobs.
fio_args() {   # sets the FIO array
  FIO=(--name="$1" --directory="$2" --numjobs=1 --size=4G
       --bs=16M --direct=1 --ioengine=libaio --iodepth=64 --group_reporting)
}

case "$TEST" in
  disk-space)
    FILE="$DIR/diskfill.bin"
    cleanup() { rm -f -- "$FILE"; }
    trap cleanup EXIT INT TERM
    # If fallocate fails, do not leave a partial file behind.
    fallocate -l "$BYTES" "$FILE"
    echo "Disk stress: allocated $BYTES bytes. Holding for ${DURATION}s."
    sleep "$DURATION"
    ;;
  disk-read)
    WORK="$DIR/disk-read"
    cleanup() { rm -rf -- "$WORK"; }
    trap cleanup EXIT
    trap 'exit 143' INT TERM
    mkdir -p "$WORK"
    echo "Preparing ${JOBS} x 256 MiB read files (one short write burst)."
    fio_args epl421-read "$WORK"
    fio "${FIO[@]}" --rw=write --output=/dev/null
    echo "Reading at $((BYTES / 1000000)) MB/s total for ${DURATION}s."
    fio "${FIO[@]}" --rw=read --readonly \
         --runtime="$DURATION" --time_based
    ;;
  disk-write)
    WORK="$DIR/disk-write"
    cleanup() { rm -rf -- "$WORK"; }
    trap cleanup EXIT
    trap 'exit 143' INT TERM
    mkdir -p "$WORK"
    echo "Writing at $((BYTES / 1000000)) MB/s total for ${DURATION}s."
    fio_args epl421-write "$WORK"
    fio "${FIO[@]}" --rw=write \
        --runtime="$DURATION" --time_based
    ;;
  *) echo "Unknown test: $TEST" >&2; exit 2;;
esac
