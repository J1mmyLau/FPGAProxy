#!/bin/bash
# End-to-end test of the bare-metal proxy router in simulation, with real hosts on TAPs:
#   LAN host (tap0, 192.168.10.100) <-> [simulated SoC + router firmware] <-> WAN netns (tap1,
#   10.0.0.1: ssserver from shadowsocks-rust, HTTP server, DNS responder).
# Results/console: build/sim-e2e.log. Throughput figures are converted to a 100 MHz SoC from the
# firmware's cycle counters ("perf:" lines).
{   # (Read whole before running: a sync replacing this file meanwhile ended runs with "Stale file handle".)
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CPU="${E2E_CPU:-vexriscv}"
# E2E_VEXII_EXTRA: more VexiiRiscv options (e.g. "--fetch-l1-sets=128"), built in its own directory
# (E2E_TAG, appended to it) so that the default build stays.
VX="${E2E_VEXII_EXTRA:-}"
OUT="${ROOT}/build/sim-e2e-${CPU}${E2E_TAG:-}"
# E2E_SWAP=1: the cables the other way round (PHY 0 on the WAN side): the router has to find it.
[ "${E2E_SWAP:-}" = 1 ] && E2E_SIM_ARGS="${E2E_SIM_ARGS:-} --eth-tap-swap"
cd "${ROOT}"
# E2E_WAN_DHCP=1: the WAN address by DHCP (a DHCP server on the WAN side) instead of the static one.
CFG=config-sim.yaml
if [ "${E2E_WAN_DHCP:-}" = 1 ]; then
    mkdir -p "${OUT}"; grep -v '^wan-' sw/baremetal/router/config-sim.yaml > "${OUT}/config-sim-dhcp.yaml"
    CFG="${OUT}/config-sim-dhcp.yaml"
fi
set -e
# Rule database preloaded in the simulated SPI flash (GEOIP / RULE-SET tests).
mkdir -p "${OUT}"
python3 scripts/mkruledb.py -o "${OUT}/ruledb.bin" --geoip test=sw/proxy/test/ruledb/test_cidr.txt \
    --geosite sites=sw/proxy/test/ruledb/sites.txt --set ads=sw/proxy/test/ruledb/ads.yaml > build/sim-e2e-build.log 2>&1
FLASH="--flash-init=${OUT}/ruledb.bin"
env/run.sh python3 sim/sim_router.py --cpu="${CPU}" --output-dir="${OUT}" --eth-tap --dts-only ${FLASH} \
    ${VX:+--vexii-extra="${VX}"} ${E2E_SIM_ARGS:-} >> build/sim-e2e-build.log 2>&1
env/run.sh make -C sw/baremetal/router clean BUILD_DIR="${OUT}" >> build/sim-e2e-build.log 2>&1
env/run.sh make -C sw/baremetal/router BUILD_DIR="${OUT}" CONFIG="${CFG}" PROFILE="${E2E_PROFILE:-}" EXTRA_CFLAGS="-DPROBE_FIRST_MS=400 -DPROBE_EARLY_MS=300 ${E2E_CFLAGS:-}" PROTOCOLS="ss vmess vless trojan socks5 http" >> build/sim-e2e-build.log 2>&1
env/run.sh python3 sim/sim_router.py --cpu="${CPU}" --output-dir="${OUT}" --eth-tap ${FLASH} \
    ${VX:+--vexii-extra="${VX}"} ${E2E_SIM_ARGS:-} --ram-init=sw/baremetal/router/router.bin --no-run >> build/sim-e2e-build.log 2>&1
cp sw/baremetal/router/router.elf sw/baremetal/router/router.elf.map "${OUT}/"   # For the profile report of this run.
chmod -R a+rX "${OUT}"
set +e
mkdir -p build/e2e-out && chmod 777 build/e2e-out
# (The test script runs from a copy: bash reads a script as it goes, and a sync replacing the file
# on the NFS-shared tree meanwhile ended a run with "Stale file handle".)
# NET_ADMIN: TAPs/routes; SYS_ADMIN (+ no AppArmor mount filter): a network namespace for the WAN
# side, all confined to this throw-away container.
docker run --rm --name "i9e2e-$$" --cap-add NET_ADMIN --cap-add SYS_ADMIN \
    --security-opt apparmor=unconfined --security-opt seccomp=unconfined --device /dev/net/tun \
    -e E2E_GDB="${E2E_GDB:-}" -e E2E_PROFILE="${E2E_PROFILE:-}" -e E2E_CAP="${E2E_CAP:-}" -e E2E_CPU="${CPU}" -e E2E_TAG="${E2E_TAG:-}" -e E2E_SWAP="${E2E_SWAP:-}" -e E2E_WAN_DHCP="${E2E_WAN_DHCP:-}" -v "${ROOT}:/w:ro" -v "${ROOT}/build/e2e-out:/out" \
    fpga-linux-test:latest bash -c 'cp /w/sw/proxy/test/sim_e2e_inner.sh /tmp/inner.sh && exec bash /tmp/inner.sh "$@"' \
    inner "${E2E_MB:-1}" "${E2E_CONNS:-1000}" "${E2E_ONLY:-}"
rc=$?
cp build/e2e-out/console.log build/sim-e2e-console.log 2>/dev/null

# Profile report: map the hottest code buckets to functions.
if [ -n "${E2E_PROFILE:-}" ] && [ -f build/sim-e2e-console.log ]; then
    echo "---- profile (functions, % of CPU samples)"
    env/run.sh sh -c "riscv64-unknown-elf-nm -n ${OUT}/router.elf > build/router.syms"
    python3 scripts/prof_report.py build/sim-e2e-console.log build/router.syms "${OUT}/router.elf.map" "${E2E_TOP:-30}"
fi
exit $rc
}
