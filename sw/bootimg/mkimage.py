#!/usr/bin/env python3
#
# Assemble linux.bin = loader + Linux Image + DTB + OpenSBI (see loader.S), plus:
#   - boot.bin        : same file, name expected by the LiteX BIOS TFTP boot.
#   - linux.flash.bin : linux.bin with the LiteX flash header (length + CRC32, little endian),
#                       to be written at FLASH_LINUX_OFFSET in the SPI flash.

import argparse
import binascii
import os
import shutil
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "hw"))
import common  # noqa: E402

MAGIC  = b"I9LXBOOT"
ALIGN  = 0x1000

def align(x, a=ALIGN):
    return (x + a - 1) & ~(a - 1)

def kernel_footprint(image):
    # RISC-V Image header: code0, code1, text_offset (u64), image_size (u64), ..., magic "RISCV".
    image_size = struct.unpack_from("<Q", image, 16)[0]
    if image[48:53] != b"RISCV" and image[56:60] != b"RSC\x05":
        print("warning: kernel Image magic not found", file=sys.stderr)
    return image_size if image_size else len(image)

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--loader",  required=True)
    p.add_argument("--kernel",  required=True)
    p.add_argument("--dtb",     required=True)
    p.add_argument("--opensbi", required=True)
    p.add_argument("--output-dir", required=True)
    args = p.parse_args()

    loader  = bytearray(open(args.loader,  "rb").read())
    kernel  = open(args.kernel,  "rb").read()
    dtb     = open(args.dtb,     "rb").read()
    opensbi = open(args.opensbi, "rb").read()

    hdr = loader.find(MAGIC)
    assert hdr >= 0, "loader header not found"

    kernel_off = align(len(loader))
    dtb_off    = align(kernel_off + len(kernel))
    sbi_off    = align(dtb_off + len(dtb))
    total      = sbi_off + len(opensbi)

    ram_base = common.MAIN_RAM_BASE
    # Checks: everything has to fit, and the moves must not clobber data not yet copied.
    footprint = kernel_footprint(kernel)
    assert len(dtb) <= common.OPENSBI_ADDR - common.DTB_ADDR, "DTB too large"
    assert len(opensbi) <= common.OPENSBI_SIZE, "OpenSBI too large"
    assert ram_base + total <= common.DTB_ADDR, \
        f"linux.bin ({total} bytes) overlaps the DTB/OpenSBI area"
    assert ram_base + footprint <= common.DTB_ADDR, \
        f"kernel footprint ({footprint} bytes incl. BSS) overlaps the DTB/OpenSBI area"

    struct.pack_into("<9I", loader, hdr + 8,
        kernel_off, len(kernel), ram_base,
        dtb_off,    len(dtb),    common.DTB_ADDR,
        sbi_off,    len(opensbi), common.OPENSBI_ADDR)

    img = bytearray(total)
    img[0:len(loader)]                  = loader
    img[kernel_off:kernel_off+len(kernel)] = kernel
    img[dtb_off:dtb_off+len(dtb)]       = dtb
    img[sbi_off:sbi_off+len(opensbi)]   = opensbi

    os.makedirs(args.output_dir, exist_ok=True)
    linux_bin = os.path.join(args.output_dir, "linux.bin")
    with open(linux_bin, "wb") as f:
        f.write(img)
    shutil.copyfile(linux_bin, os.path.join(args.output_dir, "boot.bin"))

    crc = binascii.crc32(img) & 0xffffffff
    with open(os.path.join(args.output_dir, "linux.flash.bin"), "wb") as f:
        f.write(struct.pack("<II", len(img), crc))
        f.write(img)

    free = common.DTB_ADDR - (ram_base + footprint)
    print(f"linux.bin: {total} bytes (kernel {len(kernel)}, footprint {footprint}, "
          f"dtb {len(dtb)}, opensbi {len(opensbi)}), RAM left below DTB: {free//1024} KB, "
          f"crc32 {crc:08x}")

if __name__ == "__main__":
    main()
