#!/usr/bin/env python3
#
# Generate the Linux device tree of the router SoC from the LiteX build (csr.json):
# LiteX's json2dts + router specifics (built-in initramfs, console, one MAC address per port).

import argparse
import json
import os
import re
import sys

from litex.tools.litex_json2dts_linux import generate_dts

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "hw"))
import common  # noqa: E402

# Same defaults as /etc/router.conf (eth0 = PHY0 = LAN, eth1 = PHY1 = WAN).
MAC_ADDRESSES = ["02 69 39 00 00 01", "02 69 39 00 00 02"]

def main():
    p = argparse.ArgumentParser()
    p.add_argument("csr_json")
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--bootargs-extra", default="", help="Appended to the kernel command line.")
    args = p.parse_args()

    with open(args.csr_json) as f:
        d = json.load(f)

    # Sanity: the DTS must match the memory layout linux.bin is built for.
    assert d["memories"]["main_ram"]["base"] == common.MAIN_RAM_BASE
    assert d["memories"]["main_ram"]["size"] == common.MAIN_RAM_SIZE
    assert d["memories"]["opensbi"]["base"] == common.OPENSBI_ADDR

    dts = generate_dts(d, initrd="disabled")

    # Kernel command line: rootfs is the built-in initramfs, no static IP from the BIOS settings.
    uart = d["csr_bases"]["uart"]
    bootargs = f"console=liteuart earlycon=liteuart,0x{uart:x} loglevel=6 {args.bootargs_extra}".strip()
    dts, n = re.subn(r'bootargs = "[^"]*";', f'bootargs = "{bootargs}";', dts)
    assert n == 1, "bootargs not found"

    # One fixed MAC address per port (json2dts gives none, or the BIOS one to every port).
    dts = re.sub(r"\s*local-mac-address = \[[^\]]*\];", "", dts)
    macs = iter(MAC_ADDRESSES)
    def mac_repl(m):
        return f'{m.group(0)}\n{m.group(1)}local-mac-address = [{next(macs)}];'
    dts, n = re.subn(r'( +)compatible = "litex,liteeth";', mac_repl, dts)
    assert n <= len(MAC_ADDRESSES)

    # OpenSBI adds its own reserved-memory nodes for the ranges it really uses (~320 KB of the
    # 512 KB slot): drop the LiteX one covering the whole slot (gives ~192 KB back to Linux).
    dts, n = re.subn(r"\n\s*opensbi@[0-9a-f]+ \{[^}]*\};", "", dts)
    assert n == 1, "opensbi reserved-memory node not found"

    # Hardware AEAD engine (used from user space through /dev/mem; node = address discovery).
    if "aead" in d["csr_bases"]:
        node = f"""
            aead: crypto@{d["csr_bases"]["aead"]:x} {{
                compatible = "i9plus,chacha20poly1305";
                reg = <0x{d["csr_bases"]["aead"]:x} 0x100>,
                      <0x{d["memories"]["aead"]["base"]:x} 0x{d["memories"]["aead"]["size"]:x}>;
                reg-names = "csr", "buffer";
                status = "okay";
            }};
"""
        dts, n = re.subn(r"(\n\s*leds: gpio@)", node.rstrip("\n") + r"\1", dts, count=1)
        assert n == 1, "insertion point for the AEAD node not found"

    with open(args.output, "w") as f:
        f.write(dts)
    print(f"{args.output}: written")

if __name__ == "__main__":
    main()
