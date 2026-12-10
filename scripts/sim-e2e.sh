#!/bin/bash
# End-to-end test of the bare-metal proxy router in simulation, with real hosts on TAPs:
#   LAN host (tap0, 192.168.10.100) <-> [simulated SoC + router firmware] <-> WAN netns (tap1,
#   10.0.0.1: ssserver from shadowsocks-rust, HTTP server, DNS responder).
# Results/console: build/sim-e2e.log. Throughput figures are converted to a 100 MHz SoC from the
# firmware's cycle counters ("perf:" lines).
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CPU="${E2E_CPU:-vexriscv}"
OUT="${ROOT}/build/sim-e2e-${CPU}"
cd "${ROOT}"
set -e
# Rule database preloaded in the simulated SPI flash (GEOIP / RULE-SET tests).
mkdir -p "${OUT}"
python3 scripts/mkruledb.py -o "${OUT}/ruledb.bin" --geoip test=sw/proxy/test/ruledb/test_cidr.txt \
    --geosite sites=sw/proxy/test/ruledb/sites.txt --set ads=sw/proxy/test/ruledb/ads.yaml > build/sim-e2e-build.log 2>&1
FLASH="--flash-init=${OUT}/ruledb.bin"
env/run.sh python3 sim/sim_router.py --cpu="${CPU}" --output-dir="${OUT}" --eth-tap --dts-only ${FLASH} >> build/sim-e2e-build.log 2>&1
env/run.sh make -C sw/baremetal/router clean BUILD_DIR="${OUT}" >> build/sim-e2e-build.log 2>&1
env/run.sh make -C sw/baremetal/router BUILD_DIR="${OUT}" CONFIG=config-sim.yaml PROFILE="${E2E_PROFILE:-}" PROTOCOLS="ss vmess socks5 http" >> build/sim-e2e-build.log 2>&1
env/run.sh python3 sim/sim_router.py --cpu="${CPU}" --output-dir="${OUT}" --eth-tap ${FLASH} \
    --ram-init=sw/baremetal/router/router.bin --no-run >> build/sim-e2e-build.log 2>&1
cp sw/baremetal/router/router.elf "${OUT}/router.elf"     # For the profile report of this run.
chmod -R a+rX "${OUT}"
set +e
mkdir -p build/e2e-out && chmod 777 build/e2e-out
# NET_ADMIN: TAPs/routes; SYS_ADMIN (+ no AppArmor mount filter): a network namespace for the WAN
# side, all confined to this throw-away container.
docker run --rm --name "i9e2e-$$" --cap-add NET_ADMIN --cap-add SYS_ADMIN \
    --security-opt apparmor=unconfined --security-opt seccomp=unconfined --device /dev/net/tun \
    -e E2E_GDB="${E2E_GDB:-}" -e E2E_CPU="${CPU}" -v "${ROOT}:/w:ro" -v "${ROOT}/build/e2e-out:/out" \
    fpga-linux-test:latest bash /w/sw/proxy/test/sim_e2e_inner.sh "${E2E_MB:-1}" "${E2E_CONNS:-1000}" "${E2E_ONLY:-}"
rc=$?
cp build/e2e-out/console.log build/sim-e2e-console.log 2>/dev/null

# Profile report: map the hottest code buckets to functions.
if [ -n "${E2E_PROFILE:-}" ] && [ -f build/sim-e2e-console.log ]; then
    echo "---- profile (functions, % of CPU samples)"
    env/run.sh sh -c "riscv64-unknown-elf-nm -n ${OUT}/router.elf > build/router.syms"
    python3 scripts/prof_report.py build/sim-e2e-console.log build/router.syms
fi
exit $rc
