#!/bin/bash
# Run a command with Vivado in the PATH (build host side).
# Vivado 2022.2 still links against libtinfo.so.5, which Debian 13 no longer ships: provide it as
# a private compatibility symlink to libtinfo.so.6 (ABI compatible for Vivado's use).
#   env/vivado.sh bash build_i9plus_router.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VIVADO_SETTINGS="${VIVADO_SETTINGS:-/opt/Xilinx/Vivado/2022.2/settings64.sh}"

COMPAT="${ROOT}/build/vivado-compat"
mkdir -p "${COMPAT}"
if [ ! -e "${COMPAT}/libtinfo.so.5" ]; then
    for lib in /usr/lib/x86_64-linux-gnu/libtinfo.so.6 /lib64/libtinfo.so.6; do
        [ -e "$lib" ] && ln -sf "$lib" "${COMPAT}/libtinfo.so.5" && break
    done
fi
export LD_LIBRARY_PATH="${COMPAT}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"

set +u
# shellcheck disable=SC1090
source "${VIVADO_SETTINGS}"
set -u
exec "$@"
