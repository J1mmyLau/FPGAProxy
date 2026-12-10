#!/bin/bash
# Board-side helper, run on the machine the i9plus Ext-Board (CH347, USB-C) is plugged into.
#
#   scripts/board.sh fetch     copy build outputs from the build host (BUILD_HOST, an ssh host name) to images/
#   scripts/board.sh load      load the bitstream into the FPGA (volatile, SRAM)
#   scripts/board.sh flash     write bitstream @0x000000 + firmware @0x400000 to SPI flash
#   scripts/board.sh console   open the console (serial 115200 8N1, or the JTAG UART with CONSOLE=jtag)
#   scripts/board.sh boot      load the bitstream (SRAM) and the firmware into RAM through the console
#                              (BIOS serial boot); nothing is written to the SPI flash
#   scripts/board.sh config F  write the proxy configuration F (YAML, first line "#i9cfg") to SPI flash
#                              @0xF00000 (the firmware uses it instead of its built-in one; power-cycle;
#                              at run time the control API, PUT /configs, rewrites it too)
#   scripts/board.sh ruledb F  write the rule database F (scripts/mkruledb.py: GEOIP / GEOSITE /
#                              RULE-SET contents, read in place) to SPI flash @0x800000 (max 7 MB)
#
# FW=router (default): bare-metal proxy router (build/hw-vexii + sw/baremetal/router)
# FW=linux:            Linux router (build/hw + build/images/linux.flash.bin)
#
# CABLE=ch347_jtag (default, Ext-Board) or CABLE=ft2232 (FT2232H JTAG cable). Without the Ext-Board
# there is no UART: build the bitstream with the console on JTAG (hw/i9plus_router.py --console=jtag,
# BUILD=hw-vexii-jtag) and use CONSOLE=jtag (litex_term + OpenOCD, scripts/openocd_ft2232.cfg;
# LITEX_PY: a Python with pyserial, LITEX_PATH: a copy of litex + migen, default images/tools).
# With the JTAG console the firmware's output stalls while no terminal reads it.
#
# Needs openFPGALoader (>= 0.13, CH347 support). The flash of a new module is write protected:
# `flash` passes --unprotect-flash.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMG="${ROOT}/images"
BUILD_HOST="${BUILD_HOST:-build-host}"
REMOTE_DIR="${REMOTE_DIR:-FPGA-Linux}"
CABLE=(-c "${CABLE:-ch347_jtag}" --fpga-part xc7a50tfgg484)
BUILD="${BUILD:-hw-vexii}"
LITEX_PATH="${LITEX_PATH:-${IMG}/tools}"
LITEX_PY="${LITEX_PY:-${LITEX_PATH}/venv/bin/python}"
litex_term() {
    if [ "${CONSOLE:-serial}" = jtag ]; then
        PYTHONPATH="${LITEX_PATH}" "${LITEX_PY}" -m litex.tools.litex_term jtag \
            --jtag-config "${ROOT}/scripts/openocd_ft2232.cfg" "$@"
    else
        dev="$(ls /dev/cu.usbmodem* /dev/ttyACM* /dev/ttyUSB* 2>/dev/null | head -n 1)"
        PYTHONPATH="${LITEX_PATH}" "${LITEX_PY}" -m litex.tools.litex_term "${dev}" --speed 115200 "$@"
    fi
}
FLASH_LINUX_OFFSET=0x400000

case "${1:-}" in
    fetch)
        mkdir -p "${IMG}"
        if [ "${FW:-router}" = router ]; then
            files="build/${BUILD}/gateware/i9plus_router.bit sw/baremetal/router/router.flash.bin \
                   sw/baremetal/router/router.bin"
            [ "${BUILD}" != hw-vexii ] && files="build/${BUILD}/gateware/i9plus_router.bit build/${BUILD}/router.bin"
        else
            files="build/images/i9plus_router.bit build/images/linux.flash.bin build/images/linux.bin \
                   build/images/boot.bin"
        fi
        for f in ${files}; do
            rsync -az "${BUILD_HOST}:${REMOTE_DIR}/${f}" "${IMG}/" 2>/dev/null \
                || echo "warning: ${f} not found on ${BUILD_HOST}"
        done
        ls -la "${IMG}"
        ;;
    load)
        openFPGALoader "${CABLE[@]}" "${IMG}/i9plus_router.bit"
        ;;
    flash)
        openFPGALoader "${CABLE[@]}" --unprotect-flash -f -o 0 "${IMG}/i9plus_router.bit"
        fw="${IMG}/router.flash.bin"; [ "${FW:-router}" = linux ] && fw="${IMG}/linux.flash.bin"
        openFPGALoader "${CABLE[@]}" -f -o ${FLASH_LINUX_OFFSET} --file-type bin "${fw}"
        echo "Done: power-cycle the board (or 'reboot' from Linux) to boot from flash."
        ;;
    config)
        f="${2:?usage: board.sh config <config.yaml>}"
        head -n 1 "${f}" | grep -q '^#i9cfg' || { echo "${f}: first line must start with #i9cfg"; exit 1; }
        size=$(wc -c < "${f}")
        [ "${size}" -lt 65000 ] || { echo "${f}: too large (${size} bytes, max 64 KB)"; exit 1; }
        tmp=$(mktemp -t i9cfg.XXXXXX); cat "${f}" > "${tmp}"; printf '\0' >> "${tmp}"   # NUL-terminated.
        openFPGALoader "${CABLE[@]}" --unprotect-flash -f -o 0xF00000 --file-type bin "${tmp}"
        rm -f "${tmp}"
        echo "Done: power-cycle the board; the console shows 'config: SPI flash @0xf00000'."
        ;;
    ruledb)
        f="${2:?usage: board.sh ruledb <ruledb.bin>}"
        [ "$(head -c 4 "${f}")" = "I9RD" ] || { echo "${f}: not a rule database (scripts/mkruledb.py)"; exit 1; }
        [ "$(wc -c < "${f}")" -le 7340032 ] || { echo "${f}: larger than 7 MB"; exit 1; }
        openFPGALoader "${CABLE[@]}" --unprotect-flash -f -o 0x800000 --file-type bin "${f}"
        echo "Done: power-cycle the board; the console lists the database sections ('ruledb: ...')."
        ;;
    boot)
        openFPGALoader "${CABLE[@]}" "${IMG}/i9plus_router.bit"
        litex_term --kernel "${IMG}/router.bin"
        ;;
    console)
        [ "${CONSOLE:-serial}" = jtag ] && { litex_term; exit; }
        dev="${2:-$(ls /dev/cu.usbmodem* /dev/ttyACM* /dev/ttyUSB* 2>/dev/null | head -n 1)}"
        [ -n "${dev}" ] || { echo "no serial device found"; exit 1; }
        echo "Console on ${dev} (exit: Ctrl-A K / Ctrl-A \\)"
        if command -v picocom >/dev/null; then exec picocom -b 115200 "${dev}"; fi
        exec screen "${dev}" 115200
        ;;
    *)
        sed -n '2,10p' "$0"; exit 1 ;;
esac
