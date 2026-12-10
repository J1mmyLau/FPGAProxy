#!/bin/bash
# Push the project sources from this machine to the build host (BUILD_HOST: an ssh host name).
#   scripts/sync.sh            -> rsync to ${BUILD_HOST}:~/FPGA-Linux
#   scripts/sync.sh pull PATH  -> fetch PATH (relative to the project) back from the build host
set -euo pipefail
BUILD_HOST="${BUILD_HOST:-build-host}"
REMOTE_DIR="${REMOTE_DIR:-FPGA-Linux}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "${1:-}" = "pull" ]; then
    shift
    for p in "$@"; do
        mkdir -p "${ROOT}/$(dirname "$p")"
        rsync -az "${BUILD_HOST}:${REMOTE_DIR}/$p" "${ROOT}/$(dirname "$p")/"
    done
    exit 0
fi

rsync -az --delete \
    --exclude '/deps/' --exclude '/.venv/' --exclude '/build/' --exclude '/images/' --exclude '/.git/' \
    --exclude '__pycache__/' --exclude '.DS_Store' --exclude '.nfs*' \
    --exclude '/sw/baremetal/*/*.elf' --exclude '/sw/baremetal/*/*.bin' \
    --exclude '/sw/baremetal/*/*.map' --exclude '/sw/baremetal/*/*.d' \
    "${ROOT}/" "${BUILD_HOST}:${REMOTE_DIR}/"
