#!/usr/bin/env python3
#
# LiteX SoC for a Linux soft router on the Colorlight i9plus v6.1 (XC7A50T + 8 MB SDR SDRAM).
#
#   CPU      : VexRiscv-SMP RV32IMAC + MMU, 16K/16K L1, 64 KB L2 (see common.py)
#   Memory   : M12L64322A 8 MB SDR SDRAM, 32-bit @ sys_clk (I9SDRPHY + MMCM phase leveling)
#   Network  : 2x RGMII 1000BASE-T (B50612D) -> LiteEth MACs (Linux eth0 = PHY0/LAN, eth1 = PHY1/WAN)
#   Boot     : LiteX BIOS -> serial / TFTP / SPI flash -> linux.bin (loader+Image+DTB+OpenSBI)
#   Misc     : CH347 UART console, SPI flash (memory mapped, x1), LED.
#
# Usage (see Makefile):
#   ./i9plus_router.py --output-dir=../build/hw              # elaborate + BIOS (no Vivado)
#   ./i9plus_router.py --output-dir=../build/hw --build      # + run Vivado
#   ./i9plus_router.py --output-dir=../build/hw --load       # load bitstream over CH347 JTAG

import os
import sys
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from migen import *

from litex.gen import *
from litex.build.io import DDROutput

from litex.soc.cores.clock import S7PLL, S7MMCM, S7IDELAYCTRL
from litex.soc.interconnect.csr import CSR, CSRStorage, CSRStatus
from litex.soc.integration.soc_core import SoCCore
from litex.soc.integration.builder import Builder
from litex.soc.cores.led import LedChaser

from sdrphy import I9SDRPHY, M12L64322A_7, iob_constraints, use_sdr_init_without_test_mode

from liteeth.phy import LiteEthS7PHYRGMII

from litespi.modules import MX25L12833F
from litespi.opcodes import SpiNorFlashOpCodes as Codes

import i9plus_platform
import common
import cpu_select

# CRG ----------------------------------------------------------------------------------------------

class S7MMCMPhaseStepper(LiteXModule):
    """Run-time phase shift of a 7-series MMCM output, with the CSRs of LiteX's IntelPLLPhaseStepper
    (`dir` 1: later, `step` write: one step, `busy`, `position` signed steps from the build-time
    phase, `steps` per period of the output). Named `sdram_clk_phase` in a SoC whose SDRAM clock
    comes from that output, it drives the BIOS's SDRAM clock phase leveling (liblitedram
    sdram_clk_phase_leveling(): scan one period, centre the longest passing window, every boot).
    One step = `fine` MMCM fine-phase steps (1/56 of the VCO period each)."""
    def __init__(self, pll, clkout, fine=8):
        pll.expose_dps("sys", with_csr=False)
        pll.params[f"p_CLKOUT{clkout}_USE_FINE_PS"] = "TRUE"
        self._config = lambda: pll.compute_config()   # Not the MMCM itself (it would become a submodule).
        self._clkout = clkout
        self._fine   = fine
        self.dir      = CSRStorage(1, reset=1, description="Step direction (1: later, 0: earlier).")
        self.step     = CSR()
        self.busy     = CSRStatus(description="A step is in progress.")
        self.position = CSRStatus(16, description="Signed steps from the build-time phase.")
        self.steps    = CSRStatus(16, description="Steps per period of the output.")

        # # #

        left     = Signal(max=fine + 1)
        position = Signal((16, True))
        self.comb += pll.psincdec.eq(self.dir.storage)
        self.fsm = fsm = FSM(reset_state="IDLE")
        fsm.act("IDLE",
            If(self.step.re, NextValue(left, fine), NextState("SHIFT"))
        )
        fsm.act("SHIFT",                                  # One fine step: PSEN for one PSCLK cycle,
            pll.psen.eq(1),                               # then wait for PSDONE (12 cycles later).
            NextState("WAIT")
        )
        fsm.act("WAIT",
            If(pll.psdone,
                NextValue(left, left - 1),
                If(left == 1,
                    NextValue(position, position + Mux(self.dir.storage, 1, -1)),
                    NextState("IDLE")
                ).Else(NextState("SHIFT"))
            )
        )
        self.comb += [
            self.busy.status.eq(~fsm.ongoing("IDLE")),
            self.position.status.eq(position),
        ]

    def do_finalize(self):
        divide = self._config()[f"clkout{self._clkout}_divide"]
        self.comb += self.steps.status.eq(56 * divide // self._fine)


class _CRG(LiteXModule):
    def __init__(self, platform, sys_clk_freq, sdram_phase, sdram_cal=True):
        self.rst       = Signal()
        self.cd_sys    = ClockDomain()
        self.cd_sys_ps = ClockDomain()
        self.cd_idelay = ClockDomain()

        # # #

        # MMCM: its fine phase shift lets the BIOS calibrate the SDRAM clock phase at every boot
        # (measured on a v6.1 module: 100 MHz + rdly=1 centres around 241 deg with a 214 deg window;
        # 50 MHz + rdly=0 centres around 134 deg with a 223 deg window).
        self.pll = pll = (S7MMCM if sdram_cal else S7PLL)(speedgrade=-1)
        # SoC reset (ctrl soc_rst: a one-cycle pulse; the watchdog: a level held until sys is reset)
        # -> a 16-cycle MMCM reset pulse from its rising edge. LiteX samples the MMCM reset with clk25
        # (8 flip-flops, add_reset_delay): a one-cycle pulse at ~108 MHz was caught ~1 time in 4, and a
        # level would hold the MMCM in reset for good (its clock stops sys, which never clears it). 16
        # cycles (~150 ns) are seen 3-4 times and end before the delayed reset stops the clock (8 x 40 ns).
        rst_prev = Signal()
        rst_cnt  = Signal(5)
        self.sync += [
            rst_prev.eq(self.rst),
            If(self.rst & ~rst_prev, rst_cnt.eq(16)).Elif(rst_cnt != 0, rst_cnt.eq(rst_cnt - 1)),
        ]
        self.comb += pll.reset.eq(rst_cnt != 0)
        pll.register_clkin(platform.request("clk25"), 25e6)
        # The 200 MHz first: CLKOUT0 is the one output with a fractional divider. sys and the SDRAM
        # clock need the same (integer) one: "107.69 MHz" once got a fractional sys clock next to an
        # integer SDRAM clock, 107.30 vs 108.52 MHz, and the SDRAM never worked.
        pll.create_clkout(self.cd_idelay, 200e6)
        pll.create_clkout(self.cd_sys,    sys_clk_freq)
        pll.create_clkout(self.cd_sys_ps, sys_clk_freq, phase=sdram_phase)
        platform.add_false_path_constraints(self.cd_sys.clk, pll.clkin)

        # SDRAM clock: phase-shifted copy of sys_clk forwarded through an ODDR.
        self.specials += DDROutput(1, 0, platform.request("sdram_clock"), ClockSignal("sys_ps"))

        # IDELAYCTRL for the RGMII RX input delays.
        self.idelayctrl = S7IDELAYCTRL(self.cd_idelay)

    def do_finalize(self):
        c = self.pll.compute_config()
        assert c["clkout1_divide"] == c["clkout2_divide"], \
            f"sys and SDRAM clocks differ: VCO {c['vco']/1e6:.2f} MHz / {c['clkout1_divide']} vs / {c['clkout2_divide']}"
        print(f"MMCM: VCO {c['vco']/1e6:.3f} MHz, sys + SDRAM clock {c['clkout1_freq']/1e6:.3f} MHz "
              f"(/{c['clkout1_divide']}), IDELAY {c['clkout0_freq']/1e6:.3f} MHz (/{c['clkout0_divide']})")

# RouterSoC ----------------------------------------------------------------------------------------

class RouterSoC(SoCCore):
    def __init__(self, toolchain="vivado", sys_clk_freq=100e6, sdram_phase=None, uart_baudrate=115200, console="serial",
        sdram_cal=True, sdram_rdly=None,
        with_eth1=True, with_crypto=True, cpu="vexriscv", vexii_extra="", with_natfast=True):
        platform = i9plus_platform.Platform(toolchain=toolchain)
        if sdram_phase is None:
            sdram_phase = 240 if sys_clk_freq > 75e6 else 135   # Measured window centre (see _CRG).

        # CPU configuration (must be set before SoCCore instantiates the CPU).
        cpu_kwargs, _ = cpu_select.configure(cpu, vexii_extra)

        # CRG --------------------------------------------------------------------------------------
        self.crg = _CRG(platform, sys_clk_freq, sdram_phase, sdram_cal)

        # SoCCore ----------------------------------------------------------------------------------
        SoCCore.__init__(self, platform, sys_clk_freq,
            ident                = "i9plus RISC-V Linux router (LiteX/VexRiscv-SMP)",
            integrated_rom_size  = common.ROM_SIZE,
            integrated_sram_size = common.SRAM_SIZE,
            uart_name            = {"serial": "serial", "jtag": "jtag_uart"}[console],
            uart_baudrate        = uart_baudrate,
            **cpu_kwargs
        )
        if cpu == "vexriscv":
            common.fixup_opensbi_region(self)
        common.add_common_constants(self)

        # SDRAM clock phase leveling by the BIOS (CSRs sdram_clk_phase_*, clkout2 = sys_ps). Its
        # check must reach the SDRAM: the BIOS cannot flush VexiiRiscv's caches (no Zicbom, no
        # CONFIG_L2_SIZE), so it writes and reads back 256 KiB (> L1 16 KiB + L2 64 KiB).
        if sdram_cal:
            self.sdram_clk_phase = S7MMCMPhaseStepper(self.crg.pll, clkout=2)
            self.add_constant("SDRAM_CLK_PHASE_CHECK_WORDS", 65536)

        # SDRAM (8 MB, through the write-back L2: required since the DQM pins are tied low) ------
        use_sdr_init_without_test_mode()     # No "Reset DLL" MRS (A8: test mode on SDR SDRAMs).
        self.sdrphy = I9SDRPHY(platform.request("sdram"), sys_clk_freq, extra=sdram_rdly)
        iob_constraints(platform)
        common.add_sdram_guarded(self, "sdram",
            phy           = self.sdrphy,
            module        = M12L64322A_7(sys_clk_freq, "1:1"),
            size          = common.MAIN_RAM_SIZE,
            l2_cache_size = common.L2_SIZE,     # LiteX L2 (VexRiscv) / RMW guard (VexiiRiscv).
        )
        common.add_memguard(self)

        # Ethernet: PHY0 -> "ethmac" (Linux eth0, LAN, also used by the BIOS for TFTP boot) -------
        self.ethphy = LiteEthS7PHYRGMII(
            clock_pads = platform.request("eth_clocks", 0),
            pads       = platform.request("eth", 0),  # Owns the shared MDIO/MDC/RESET pins.
            tx_delay   = 0,                            # B50612D adds the RGMII TX clock delay.
        )
        common.add_eth(self, 0, self.ethphy, "ethphy_eth", fastpath=with_eth1,
            local_ip  = common.LAN_BIOS_IP,
            remote_ip = common.LAN_TFTP_IP,
        )

        # Ethernet: PHY1 -> "ethmac1" (Linux eth1, WAN) --------------------------------------------
        if with_eth1:
            self.ethphy1 = LiteEthS7PHYRGMII(
                clock_pads         = platform.request("eth_clocks", 1),
                pads               = platform.request("eth", 1),
                tx_delay           = 0,
                with_hw_init_reset = False,  # Shared RESET pin is driven by ethphy (PHY0).
            )
            common.add_eth(self, 1, self.ethphy1, "ethphy1_eth", fastpath=True)
            common.add_natfast(self, enable=with_natfast)
            common.add_port_swap(self)

        # SPI Flash: memory-mapped (BIOS boot, rule database read in place) + master (the firmware
        # erases/programs its configuration area) ---------------------------------------------------
        self.add_spi_flash(mode="1x", module=MX25L12833F(Codes.READ_1_1_1), clk_freq=25e6,
            with_master=True)
        common.add_flash_layout(self, config_offset=0xF00000, config_size=0x100000,
            ruledb_offset=0x800000, ruledb_size=0x700000)
        self.add_constant("FLASH_BOOT_ADDRESS",
            self.bus.regions["spiflash"].origin + common.FLASH_LINUX_OFFSET)

        # Hardware crypto (ChaCha20-Poly1305 AEAD engine) -----------------------------------------
        if with_crypto:
            common.add_crypto(self)
        common.add_dmacopy(self)

        # Die temperature / supplies (firmware thermal protection) ----------------------------------
        common.add_xadc(self, sys_clk_freq)

        # Carrier status LEDs (blue LED0-3, RJ45 LEDs) ---------------------------------------------
        if common.WITH_STATUS_LEDS:
            common.add_status_leds(self, Cat(platform.request("carrier_led"), platform.request("eth_led")))
            common.add_keys(self, platform.request("carrier_key"))

        # Hardware watchdog (the firmware enables and feeds it) -------------------------------------
        common.add_watchdog(self, sys_clk_freq)

        # LED --------------------------------------------------------------------------------------
        self.leds = LedChaser(
            pads         = platform.request_all("user_led"),
            sys_clk_freq = sys_clk_freq,
        )

# Build --------------------------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="i9plus RISC-V Linux router SoC.")
    parser.add_argument("--output-dir",    default="build/hw",       help="Build directory.")
    parser.add_argument("--toolchain",     default="vivado",         help="FPGA toolchain (vivado or openxc7).")
    parser.add_argument("--sys-clk-freq",  default=100e6, type=float, help="System clock frequency.")
    parser.add_argument("--sdram-phase",   default=None,  type=float,
        help="SDRAM clock phase (degrees, default 240 at >75 MHz / 135 otherwise).")
    parser.add_argument("--uart-baudrate", default=115200, type=int,  help="UART baudrate.")
    parser.add_argument("--sdram-rdly",    default=None, type=int,
        help="SDRAM read capture delay at reset, extra cycles after CL+1 (CSR sdrphy_rdly, 0..2).")
    parser.add_argument("--no-sdram-cal",  action="store_true",
        help="Fixed SDRAM clock phase (--sdram-phase, PLL) instead of the BIOS's phase leveling at boot.")
    parser.add_argument("--console",       default="serial", choices=["serial", "jtag"],
        help="Console: serial (Ext-Board CH347 UART, pins R2/T4) or jtag (JTAG UART through the FPGA's "
             "JTAG port: only a JTAG cable needed; litex_term jtag; output stalls while no terminal reads it).")
    parser.add_argument("--without-eth1",  action="store_true",       help="Only instantiate the PHY0 MAC.")
    parser.add_argument("--without-crypto", action="store_true",      help="No hardware AEAD engine.")
    parser.add_argument("--cpu",           default="vexriscv", choices=["vexriscv", "vexii"],
        help="vexriscv: Linux capable VexRiscv-SMP; vexii: VexiiRiscv for the bare-metal proxy firmware.")
    parser.add_argument("--no-natfast",    action="store_true",
                        help="Without the NAT fast path (natfast.py) between the two MACs.")
    parser.add_argument("--vexii-extra",   default="",
        help="More VexiiRiscv generator options, e.g. \"--relaxed-btb\" (faster sys_clk).")
    parser.add_argument("--vivado-opt",    default=None,
        help="opt_design directive (default: default; Explore above 100 MHz).")
    parser.add_argument("--vivado-place",  default=None,
        help="place_design directive (default: ExtraTimingOpt; ExtraNetDelay_high above 100 MHz, the only "
             "one of six tried that met timing at 110 MHz).")
    parser.add_argument("--no-x25519",     action="store_true",
                        help="Without the X25519 engine (crypto/x25519.py).")
    parser.add_argument("--no-port-swap",  action="store_true",
                        help="Without the port swap crossbar (ethdma0 always on PHY 0 / LAN).")
    parser.add_argument("--no-status-leds", action="store_true",
                        help="Without the carrier's status LEDs (blue LED0-3 and RJ45 LEDs of the XI050B4).")
    parser.add_argument("--no-watchdog",   action="store_true",       help="No hardware watchdog.")
    parser.add_argument("--no-rsa",        action="store_true",       help="No RSA engine (crypto/rsa.py).")
    parser.add_argument("--rsa-npe",       default=None, type=int,    help="RSA engine elements (default 32).")
    parser.add_argument("--no-chacha",     action="store_true",
                        help="No ChaCha20-Poly1305 engine (software ChaCha20; room for the RSA engine).")
    parser.add_argument("--sha256",        action="store_true",
                        help="With the SHA-256 compression engine (crypto/sha256.py; timing not met at 107.5 MHz).")
    parser.add_argument("--wan-nbufs",     default=None, type=int,
        help="RX DMA buffers of the WAN MAC (power of 2; default common.ETH_NBUFS[1]).")
    parser.add_argument("--no-dma-interleave", action="store_true",
        help="DMA bus: one master at a time (the default interleaves the masters' bursts).")
    parser.add_argument("--build",         action="store_true",       help="Run the FPGA toolchain.")
    parser.add_argument("--no-compile-software", action="store_true", help="Skip the BIOS build.")
    parser.add_argument("--load",          action="store_true",       help="Load bitstream (SRAM, volatile).")
    args = parser.parse_args()
    if args.no_x25519:
        common.WITH_X25519 = False
    if args.no_watchdog:
        common.WITH_WATCHDOG = False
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
    if args.no_status_leds:
        common.WITH_STATUS_LEDS = False
    if args.wan_nbufs:
        assert args.wan_nbufs & (args.wan_nbufs - 1) == 0, "--wan-nbufs: a power of 2"
        common.ETH_NBUFS[1] = args.wan_nbufs

    if not args.no_dma_interleave:
        common.interleave_dma_bus()
    soc = RouterSoC(
        toolchain     = args.toolchain,
        sys_clk_freq  = args.sys_clk_freq,
        sdram_phase   = args.sdram_phase,
        uart_baudrate = args.uart_baudrate,
        console       = args.console,
        sdram_cal     = not args.no_sdram_cal,
        sdram_rdly    = args.sdram_rdly,
        with_eth1     = not args.without_eth1,
        with_natfast  = not args.no_natfast,
        with_crypto   = not args.without_crypto,
        cpu           = args.cpu,
        vexii_extra   = args.vexii_extra,
    )
    builder = Builder(soc,
        output_dir       = args.output_dir,
        csr_json         = os.path.join(args.output_dir, "csr.json"),
        csr_csv          = os.path.join(args.output_dir, "csr.csv"),
        compile_software = not args.no_compile_software,
        compile_gateware = args.build,
    )
    toolchain_kwargs = {}
    if args.toolchain == "vivado":
        fast = args.sys_clk_freq > 100e6
        toolchain_kwargs = dict(
            vivado_opt_directive                 = args.vivado_opt or ("Explore" if fast else "default"),
            vivado_place_directive               = args.vivado_place or ("ExtraNetDelay_high" if fast else "ExtraTimingOpt"),
            vivado_post_place_phys_opt_directive = "AggressiveExplore",
            vivado_route_directive               = "AggressiveExplore",
            vivado_post_route_phys_opt_directive = "AggressiveExplore",
        )
    builder.build(build_name="i9plus_router", run=args.build, **toolchain_kwargs)

    if args.load:
        prog = soc.platform.create_programmer()
        prog.load_bitstream(builder.get_bitstream_filename(mode="sram"))

if __name__ == "__main__":
    main()
