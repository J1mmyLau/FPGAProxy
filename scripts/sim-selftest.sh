#!/bin/bash
# Run `make sim` non-interactively, stop it once the rootfs self-test prints its result (or after
# SIM_TIMEOUT seconds). Console output: build/sim.log.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="${SIM_LOG:-${ROOT}/build/sim.log}"
SIM_TIMEOUT="${SIM_TIMEOUT:-5400}"
cd "${ROOT}"

# stdin: a pipe that never delivers data nor EOF (the console model polls stdin).
export RUN_NAME="i9sim-$$"
# stdbuf: line-buffered console (the simulator's stdout is a pipe).
( tail -f /dev/null | stdbuf -oL -eL make "${SIM_TARGET:-sim}" SIM_ARGS="--non-interactive" "$@" > "${LOG}" 2>&1 ) &
start=$(date +%s)
result=""
while :; do
    if grep -aqE "SELFTEST: RESULT|BENCH DONE" "${LOG}" 2>/dev/null; then
        sleep 5; result=$(grep -aE "SELFTEST: RESULT|BENCH DONE" "${LOG}" | tail -n 1); break
    fi
    if grep -aqE "Kernel panic|Error [0-9]+$|make: \*\*\*" "${LOG}" 2>/dev/null; then
        result="SELFTEST: RESULT FAIL (simulation error, see ${LOG})"; break
    fi
    if [ $(( $(date +%s) - start )) -gt "${SIM_TIMEOUT}" ]; then
        result="SELFTEST: RESULT FAIL (timeout)"; break
    fi
    sleep 10
done
docker kill "${RUN_NAME}" >/dev/null 2>&1 || true
pkill -P $$ >/dev/null 2>&1 || true
echo "${result} after $(( $(date +%s) - start )) s"
[[ "${result}" == *PASS* || "${result}" == *"BENCH DONE"* ]]
