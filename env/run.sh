#!/bin/bash
# Run a command inside the builder container, with the project mounted at the same path.
#   env/run.sh <command...>        e.g. env/run.sh make sim
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${BUILDER_IMAGE:-fpga-linux-builder:latest}"

TTY_ARGS=()
if [ -t 0 ] && [ -t 1 ]; then TTY_ARGS=(-it); fi

# PYTHONHASHSEED fixed: LiteX builds VexiiRiscv's "--with-isa=" from a set, so with Python's random
# string hashing every run spelt it in another order, missed the interface metadata / netlist
# caches (both keyed by an md5 of the arguments) and ran sbt twice (~20 min).
# Big, throw-away build trees (Buildroot) go to BUILD_SCRATCH (defaults to the project).
BUILD_SCRATCH="${BUILD_SCRATCH:-${PROJECT_ROOT}/build}"
mkdir -p "${BUILD_SCRATCH}"

NAME_ARGS=()
if [ -n "${RUN_NAME:-}" ]; then NAME_ARGS=(--name "${RUN_NAME}"); fi

exec docker run --rm "${TTY_ARGS[@]}" "${NAME_ARGS[@]}" \
    --network host \
    --user "$(id -u):$(id -g)" \
    -e HOME="${HOME}" -e BUILD_USER="$(id -un)" \
    -e PROJECT_ROOT="${PROJECT_ROOT}" -e BUILD_SCRATCH="${BUILD_SCRATCH}" \
    -e PIP_INDEX_URL="${PIP_INDEX_URL:-https://mirrors.zju.edu.cn/pypi/web/simple}" \
    -e MAKEFLAGS="${MAKEFLAGS:-}" \
    -e PYTHONHASHSEED="${PYTHONHASHSEED:-0}" \
    -v "${HOME}:${HOME}" \
    $( [ "${BUILD_SCRATCH#${HOME}}" = "${BUILD_SCRATCH}" ] && echo "-v ${BUILD_SCRATCH}:${BUILD_SCRATCH}" ) \
    -w "${PWD}" \
    "${IMAGE}" "$@"
