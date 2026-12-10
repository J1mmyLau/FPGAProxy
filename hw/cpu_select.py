#
# CPU selection for the router SoC (board and simulation).
#
#   vexriscv : VexRiscv-SMP, RV32IMAC + MMU (Linux capable), write-through L1, LiteX L2.
#   vexii    : VexiiRiscv, M-mode RV32IMC for the bare-metal firmware: write-back L1 D$ (stores hit
#              in the cache instead of crossing the bus), BTB/GShare/RAS, coherent L2 and a
#              coherent DMA port. Its memory bus only issues full cache-line writes, which suits
#              the board's SDRAM (DQM tied low).
#
# Returns the SoCCore cpu_type / cpu_variant and whether the SoC must add the LiteX L2 itself.

import argparse

VEXII_ARGS = [
    "--cpu-variant", "cached",
    "--with-isa", "c",
    "--l2-bytes", "65536",
    "--l2-ways", "4",
    "--with-coherent-dma",
    "--update-repo", "recommended",
    "--vexii-args="
        "--fetch-l1-ways=4 --fetch-l1-sets=64 "
        "--lsu-l1-ways=4 --lsu-l1-sets=64 "
        "--with-btb --with-gshare --with-ras --with-late-alu",
]

def configure(cpu, vexii_extra=""):
    """vexii_extra: more VexiiRiscv generator options (appended to --vexii-args), e.g. the timing
    relaxation "--relaxed-btb" for a faster sys_clk (the "cached" variant has --relaxed-branch already:
    giving it twice fails)."""
    if cpu == "vexriscv":
        import common
        common.configure_cpu()
        return dict(cpu_type="vexriscv_smp", cpu_variant="linux"), True
    if cpu == "vexii":
        from litex.soc.cores.cpu.vexiiriscv import VexiiRiscv
        import os
        from litex import get_data_mod
        p = argparse.ArgumentParser()
        p.add_argument("--cpu-variant")
        VexiiRiscv.args_fill(p)
        vargs = list(VEXII_ARGS)
        if vexii_extra:
            i = [k for k, v in enumerate(vargs) if v.startswith("--vexii-args=")][0]
            vargs[i] += " " + vexii_extra.strip()
        # Clone/checkout the pinned VexiiRiscv once, then do not touch the network again.
        repo = os.path.join(get_data_mod("cpu", "vexiiriscv").data_location, "ext", "VexiiRiscv", ".git")
        if os.path.exists(repo):
            vargs[vargs.index("recommended")] = "no"
        args = p.parse_args(vargs)
        VexiiRiscv.args_read(args)
        return dict(cpu_type="vexiiriscv", cpu_variant=args.cpu_variant), False
    raise ValueError(f"unknown cpu {cpu}")
