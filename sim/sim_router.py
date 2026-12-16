#!/usr/bin/env python3
#
# Verilator simulation of the router SoC: same CPU (hw/common.py), same 64 KB L2, same 8 MB
# memory map and SDRAM module, same peripheral/IRQ/CSR order as the board, so that the very
# linux.bin built for the board (with a DTB generated from this SoC) boots unchanged.
#
# Board-only parts are replaced by models: the SDRAM by LiteDRAM's SDRAMPHYModel (preloaded with
# linux.bin, the BIOS then jumps to it) and the two RGMII PHYs by a "crossover cable": frames sent
# by ethmac (eth0, LAN) are received by ethmac1 (eth1, WAN) and vice versa. With the router
# scripts this gives a full DHCP exchange between the router's own WAN client and LAN server.
#
#   ./sim_router.py --output-dir build/sim --dts-only          # pass 1: csr.json for the DTB
#   ./sim_router.py --output-dir build/sim --ram-init linux.bin # pass 2: build + run

import os
import sys
import argparse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "hw"))

from migen import *

from litex.gen import *
from litex.build.generic_platform import Pins, Subsignal
from litex.build.sim import SimPlatform
from litex.build.sim.config import SimConfig

from litex.soc.interconnect import stream
from litex.soc.interconnect.csr import CSRStorage, CSRStatus
from litex.soc.integration.soc_core import SoCCore
from litex.soc.integration.builder import Builder
from litex.soc.integration.common import get_mem_data
from litex.soc.cores.led import LedChaser

from litedram.modules import M12L64322A
from litedram.phy.model import SDRAMPHYModel

from liteeth.common import eth_phy_description

import common
import cpu_select

# Platform -----------------------------------------------------------------------------------------

_io = [
    ("sys_clk", 0, Pins(1)),
    ("sys_rst", 0, Pins(1)),
    ("serial", 0,
        Subsignal("source_valid", Pins(1)),
        Subsignal("source_ready", Pins(1)),
        Subsignal("source_data",  Pins(8)),
        Subsignal("sink_valid",   Pins(1)),
        Subsignal("sink_ready",   Pins(1)),
        Subsignal("sink_data",    Pins(8)),
    ),
    ("eth", 0,
        Subsignal("source_valid", Pins(1)), Subsignal("source_ready", Pins(1)), Subsignal("source_data", Pins(8)),
        Subsignal("sink_valid",   Pins(1)), Subsignal("sink_ready",   Pins(1)), Subsignal("sink_data",   Pins(8)),
    ),
    ("eth", 1,
        Subsignal("source_valid", Pins(1)), Subsignal("source_ready", Pins(1)), Subsignal("source_data", Pins(8)),
        Subsignal("sink_valid",   Pins(1)), Subsignal("sink_ready",   Pins(1)), Subsignal("sink_data",   Pins(8)),
    ),
]

class Platform(SimPlatform):
    def __init__(self):
        SimPlatform.__init__(self, "SIM", _io)

# Crossover Ethernet "cable" -----------------------------------------------------------------------

class SimEthPHY(LiteXModule):
    """8-bit PHY stub running in the sys clock domain (MAC side only)."""
    dw          = 8
    tx_clk_freq = 1e6
    rx_clk_freq = 1e6
    def __init__(self, cd_name):
        self.sink   = stream.Endpoint(eth_phy_description(8))  # From MAC TX.
        self.source = stream.Endpoint(eth_phy_description(8))  # To MAC RX.
        cd_tx = ClockDomain(cd_name + "_tx")
        cd_rx = ClockDomain(cd_name + "_rx")
        self.clock_domains += cd_tx, cd_rx
        self.comb += [
            cd_tx.clk.eq(ClockSignal("sys")), cd_tx.rst.eq(ResetSignal("sys")),
            cd_rx.clk.eq(ClockSignal("sys")), cd_rx.rst.eq(ResetSignal("sys")),
        ]

# XADC stand-in ------------------------------------------------------------------------------------

def _xadc_raw_temp(c):
    return int(round((c + 273.15) * 4096 / 503.975))

class SimSystemMonitor(LiteXModule):
    def __init__(self):
        self.temperature = CSRStatus(12, description="Raw temperature (as the XADC's).")
        self.vccint      = CSRStatus(12, reset=int(1.00 * 4096 / 3))
        self.vccaux      = CSRStatus(12, reset=int(1.80 * 4096 / 3))
        self.vccbram     = CSRStatus(12, reset=int(1.00 * 4096 / 3))
        self.eoc         = CSRStatus()
        self.eos         = CSRStatus()
        self.sim_temperature = CSRStorage(12, reset=_xadc_raw_temp(45.0),
            description="Simulation only: the raw temperature reported.")
        self.comb += self.temperature.status.eq(self.sim_temperature.storage)

# SimSoC -------------------------------------------------------------------------------------------

class SimCRG(LiteXModule):
    """sys clock domain with a reset input (rst) held RST_CYCLES: on the board a SoC reset (soc_rst,
    the watchdog) resets the MMCM and sys stays in reset until it locks again (~10^4 cycles). With
    migen's CRG (no rst), LiteX pulses the sys reset for one cycle: VexiiRiscv then came back with
    its coherent DMA path out of step (frames written by the MAC DMA read back as stale zeros).

    miss: of every miss + 1 SoC resets, only the last is taken; the others reach the CPU only (LiteX
    resets it with soc_rst itself), as on the board with bitstreams before 2026-12-15, whose MMCM
    caught the one-cycle soc_rst ~1 time in 4 (firmware: main.c soc_reset / full_reset_check)."""
    RST_CYCLES = 1024
    def __init__(self, clk, miss=0):
        self.rst    = Signal()
        self.cd_sys = ClockDomain()
        self.cd_por = ClockDomain(reset_less=True)
        cnt = Signal(max=self.RST_CYCLES + 1, reset=self.RST_CYCLES)
        take = Signal()
        if miss:
            missed = Signal(max=miss + 1)                 # (por: kept across the resets.)
            self.comb += take.eq(self.rst & (missed == miss))
            self.sync.por += If(self.rst, If(missed == miss, missed.eq(0)).Else(missed.eq(missed + 1)))
        else:
            self.comb += take.eq(self.rst)
        self.comb += [self.cd_sys.clk.eq(clk), self.cd_por.clk.eq(clk), self.cd_sys.rst.eq(cnt != 0)]
        self.sync.por += If(take, cnt.eq(self.RST_CYCLES)).Elif(cnt != 0, cnt.eq(cnt - 1))

class RouterSimSoC(SoCCore):
    def __init__(self, ram_init=[], eth_tap=False, cpu="vexriscv", flash_init=None, with_natfast=True,
                 vexii_extra="", soc_rst_miss=0):
        platform     = Platform()
        sys_clk_freq = int(100e6)  # Nominal, as the board: firmware timers map to the same cycle counts.

        cpu_kwargs, _ = cpu_select.configure(cpu, vexii_extra)
        self.crg = SimCRG(platform.request("sys_clk"), miss=soc_rst_miss)

        SoCCore.__init__(self, platform, sys_clk_freq,
            ident                = "i9plus RISC-V Linux router (simulation)",
            integrated_rom_size  = common.ROM_SIZE,
            integrated_sram_size = common.SRAM_SIZE,
            uart_name            = "sim",
            **cpu_kwargs
        )
        if cpu == "vexriscv":
            common.fixup_opensbi_region(self)
        common.add_common_constants(self)

        # SDRAM model: same module/width as the board -> same L2/LiteDRAM datapath.
        sdram_module = M12L64322A(100e6, "1:1")
        self.sdrphy  = SDRAMPHYModel(module=sdram_module, data_width=32, clk_freq=100e6,
            init=ram_init)
        common.add_sdram_guarded(self, "sdram",
            phy           = self.sdrphy,
            module        = sdram_module,
            size          = common.MAIN_RAM_SIZE,
            l2_cache_size = common.L2_SIZE,     # LiteX L2 (VexRiscv) / RMW guard (VexiiRiscv).
        )
        common.add_memguard(self)
        if ram_init:
            self.add_constant("SDRAM_TEST_DISABLE")              # Keep the preloaded image.
            self.add_constant("ROM_BOOT_ADDRESS", common.MAIN_RAM_BASE)
        else:
            self.add_constant("MEMTEST_DATA_SIZE", 8*1024)
            self.add_constant("MEMTEST_ADDR_SIZE", 8*1024)

        # Two MACs in the same order/names as the board: wired back to back (crossover cable), or
        # each connected to a host TAP interface (end-to-end tests with real hosts).
        if eth_tap:
            from liteeth.phy.simulation.model import LiteEthPHYModel
            self.ethphy  = LiteEthPHYModel(platform.request("eth", 0))
            self.ethphy1 = LiteEthPHYModel(platform.request("eth", 1))
        else:
            self.ethphy  = SimEthPHY("ethphy_eth")
            self.ethphy1 = SimEthPHY("ethphy1_eth")
        common.add_eth(self, 0, self.ethphy,  "ethphy_eth",  with_timing_constraints=False, fastpath=True)
        common.add_eth(self, 1, self.ethphy1, "ethphy1_eth", with_timing_constraints=False, fastpath=True)
        common.add_natfast(self, enable=with_natfast)
        common.add_port_swap(self)
        if not eth_tap:
            self.comb += [
                self.ethphy.sink.connect(self.ethphy1.source),
                self.ethphy1.sink.connect(self.ethphy.source),
            ]
            # The board's ethphy/ethphy1 CSR blocks (PHY reset) are referenced by the DTS: keep them.
            self.ethphy._reset  = CSRStorage()
            self.ethphy1._reset = CSRStorage()

        # SPI flash (as the board's: memory-mapped + LiteSPI master), 64 KiB simulated chip with
        # program and sector erase: rule database at 0, configuration area at 0x8000.
        if flash_init is not None:
            from litespi.phy.generic import LiteSPIPHY
            from litespi.spi_nor_flash_module import SpiNorFlashModule
            from litespi.ids import SpiNorFlashManufacturerIDs
            from litespi.opcodes import SpiNorFlashOpCodes as Codes
            from spinor_model import SPINORFlashModel
            class SimFlash(SpiNorFlashModule):
                manufacturer_id = SpiNorFlashManufacturerIDs.NONJEDEC
                device_id       = 0x6464
                name            = "simflash64k"
                total_size      = 65536
                page_size       = 256
                total_pages     = 256
                supported_opcodes = [Codes.READ_1_1_1, Codes.PP_1_1_1]
                dummy_bits      = 0
            flash = SimFlash(Codes.READ_1_1_1, program_cmd=Codes.PP_1_1_1)
            pads = Record([("clk", 1), ("cs_n", 1), ("mosi", 1), ("miso", 1)])
            phy = LiteSPIPHY(pads, flash, device="sim", default_divisor=4, cs_delay=0)   # 1 and 2 shift the data a bit in the sim PHY
            self.add_spi_flash(phy=phy, module=flash, mode="1x", clk_freq=sys_clk_freq / 4, with_master=True)
            self.add_constant("SPIFLASH_SKIP_FREQ_INIT")   # BIOS clock calibration: hours in simulation.
            self.flash_model = SPINORFlashModel(pads=pads, flash=flash, init=flash_init, with_program=True)
            common.add_flash_layout(self, config_offset=0x8000, config_size=0x8000,
                ruledb_offset=0, ruledb_size=0x8000)

        # Hardware crypto and copy engine (same as the board).
        common.add_crypto(self, stats=True)
        common.add_dmacopy(self)

        # XADC stand-in (no XADC primitive in Verilator): the same CSRs, the temperature taken from
        # a register the firmware can set (control API, simulation builds only) to test throttling.
        self.xadc = SimSystemMonitor()

        # LED (same CSR as the board, used by router-led).
        self.leds = LedChaser(pads=Signal(1), sys_clk_freq=sys_clk_freq)
        common.add_status_leds(self, Signal(8))
        common.add_keys(self)
        common.add_watchdog(self, sys_clk_freq)

def main():
    p = argparse.ArgumentParser(description="i9plus router SoC simulation.")
    p.add_argument("--output-dir", default="build/sim")
    p.add_argument("--ram-init",   default=None, help="Image preloaded at MAIN_RAM_BASE (linux.bin).")
    p.add_argument("--dts-only",   action="store_true", help="Only elaborate (csr.json for the DTB).")
    p.add_argument("--threads",    default=1, type=int, help="Verilator threads.")
    p.add_argument("--non-interactive", action="store_true")
    p.add_argument("--eth-tap",    action="store_true", help="MACs on host TAPs tap0 (LAN) / tap1 (WAN).")
    p.add_argument("--no-run",     action="store_true", help="Build the simulator without running it.")
    p.add_argument("--cpu",        default="vexriscv", choices=["vexriscv", "vexii"])
    p.add_argument("--flash-init", default=None, help="Add the SPI flash, preloaded with this file (rule database).")
    p.add_argument("--flash",      action="store_true", help="Add the SPI flash (erased).")
    p.add_argument("--no-natfast", action="store_true", help="Without the NAT fast path between the MACs.")
    p.add_argument("--vexii-extra", default="", help="More VexiiRiscv generator options (cache sizes...).")
    p.add_argument("--dma-interleave", action="store_true", help="(Default.)")
    p.add_argument("--no-dma-interleave", action="store_true",
        help="DMA bus: one master at a time (default: the masters' bursts interleaved, as on the board).")
    p.add_argument("--no-rsa",     action="store_true", help="No RSA engine.")
    p.add_argument("--rsa-npe",    default=None, type=int, help="RSA engine elements (default 32).")
    p.add_argument("--no-chacha",  action="store_true", help="No ChaCha20-Poly1305 engine (software ChaCha20).")
    p.add_argument("--sha256",     action="store_true", help="With the SHA-256 compression engine (not in the board build).")
    p.add_argument("--eth-tap-swap", action="store_true", help="PHY 0 on tap1 (WAN), PHY 1 on tap0 (LAN).")
    p.add_argument("--no-port-swap", action="store_true", help="Without the port swap crossbar.")
    p.add_argument("--soc-rst-miss", default=0, type=int,
        help="Of every N+1 SoC resets only the last is taken, the others reset the CPU only (old board CRG).")
    args = p.parse_args()
    if args.no_rsa:
        common.WITH_RSA = False
    if args.rsa_npe:
        common.RSA_NPE = args.rsa_npe
    if args.no_chacha:
        common.WITH_CHACHA = False
    if args.sha256:
        common.WITH_SHA256 = True
    if args.no_port_swap:
        common.WITH_PORT_SWAP = False

    ram_init = []
    if args.ram_init:
        ram_init = get_mem_data(args.ram_init, data_width=32, endianness="little",
            offset=common.MAIN_RAM_BASE)

    flash_init = None
    if args.flash_init:
        flash_init = list(open(args.flash_init, "rb").read())
    elif args.flash:
        flash_init = []
    if not args.no_dma_interleave:
        common.interleave_dma_bus()
    soc = RouterSimSoC(ram_init=ram_init, eth_tap=args.eth_tap, cpu=args.cpu, flash_init=flash_init,
        with_natfast=not args.no_natfast, vexii_extra=args.vexii_extra, soc_rst_miss=args.soc_rst_miss)
    builder = Builder(soc,
        output_dir       = args.output_dir,
        csr_json         = os.path.join(args.output_dir, "csr.json"),
        csr_csv          = os.path.join(args.output_dir, "csr.csv"),
        compile_gateware = not args.dts_only,
    )

    sim_config = SimConfig()
    sim_config.add_clocker("sys_clk", freq_hz=100e6)
    sim_config.add_module("serial2console", "serial")
    if args.eth_tap:          # (--eth-tap-swap: the cables the other way round, PHY 0 on the WAN side.)
        taps = [("tap0", "192.168.10.100"), ("tap1", "10.0.0.1")][::-1 if args.eth_tap_swap else 1]
        sim_config.add_module("ethernet", ("eth", 0), args={"interface": taps[0][0], "ip": taps[0][1]})
        sim_config.add_module("ethernet", ("eth", 1), args={"interface": taps[1][0], "ip": taps[1][1]})

    builder.build(
        sim_config  = sim_config,
        run         = not (args.dts_only or args.no_run),
        opt_level   = "O3",
        threads     = args.threads,
        interactive = not args.non_interactive,
    )
    if args.no_run:
        # LiteX only compiles the simulator as part of a run: compile it here (run it later, e.g.
        # as root for the TAP interfaces).
        import subprocess
        subprocess.check_call(["bash", "build_sim.sh"], cwd=builder.gateware_dir)

if __name__ == "__main__":
    main()
