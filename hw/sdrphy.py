#
# SDR SDRAM PHY for the i9plus board: LiteDRAM's GENSDRPHY (1:1) with
#   * a run-time read capture delay: CSR `rdly` = extra sys cycles (0..max_extra) after GENSDRPHY's
#     CL + 1 at which the read data is taken. LiteDRAM's controller takes dfi.rddata a fixed
#     read_latency after the command (it does not look at rddata_valid), so the captured DQ goes
#     through a delay line whose length rdly selects. Measured on a v6.1 module: at 100 MHz, rdly = 1
#     gives a 50/84-step (5.95 ns, 214 deg) passing window centred at 241 deg (vs 19/84 steps at
#     rdly = 0); at 50 MHz, rdly = 0 gives a 104/168-step (12.38 ns, 223 deg) window centred at 134 deg;
#   * its output registers (commands, address, DQ, DQ output enables) placed in the IOBs
#     (`iob_constraints`), so that every pin switches at the same time.
# The SDRAM clock phase is calibrated by the BIOS at boot (sdram_clk_phase, see i9plus_router.py).
#

from migen import *

from litex.build.io import SDROutput, SDRTristate
from litex.soc.interconnect.csr import AutoCSR, CSRStorage

from litedram.common import *
from litedram.phy.dfi import *


class I9SDRPHY(Module, AutoCSR):
    def __init__(self, pads, sys_clk_freq=100e6, cl=None, max_extra=2, extra=None):
        pads        = PHYPadsCombiner(pads)
        addressbits = len(pads.a)
        bankbits    = len(pads.ba)
        nranks      = 1 if not hasattr(pads, "cs_n") else len(pads.cs_n)
        databits    = len(pads.dq)
        with_dm     = hasattr(pads, "dm")
        assert databits % 8 == 0
        cl = get_default_cl(memtype="SDR", tck=1/sys_clk_freq) if cl is None else cl
        if extra is None:
            extra = 1 if sys_clk_freq > 75e6 else 0   # Measured (see the header).

        # read_latency: GENSDRPHY's CL + 1, + max_extra (the longest capture delay), + 1 (the
        # delay line's output register). The controller's read/write turnarounds wait for it (the
        # SDRAM itself drives DQ for CL cycles whatever the capture delay).
        self.settings = PhySettings(
            phytype       = "GENSDRPHY",
            memtype       = "SDR",
            databits      = databits,
            dfi_databits  = databits,
            nranks        = nranks,
            nphases       = 1,
            rdphase       = 0,
            wrphase       = 0,
            cl            = cl,
            read_latency  = cl + 2 + max_extra,
            write_latency = 0,
            with_dm       = with_dm,
        )
        self.dfi = dfi = Interface(addressbits, bankbits, nranks, databits)
        self.rdly = CSRStorage(2, reset=extra,
            description=f"Read capture delay: extra cycles after CL + 1 (0..{max_extra}).")

        # # #

        for pads_group in range(len(pads.groups)):
            pads.sel_group(pads_group)
            commands = {
                "cs_n"  : ("cs_n",    "optional"),
                "a"     : ("address", "required"),
                "ba"    : ("bank",    "required"),
                "ras_n" : ("ras_n",   "required"),
                "cas_n" : ("cas_n",   "required"),
                "we_n"  : ("we_n",    "required"),
                "cke"   : ("cke",     "optional"),
            }
            for pad_name, (dfi_name, pad_type) in commands.items():
                pad = getattr(pads, pad_name, None)
                if pad is None:
                    if pad_type == "required":
                        raise ValueError(f"DRAM pad {pad_name} required but not found in pads.")
                    continue
                for i in range(len(pad)):
                    self.specials += SDROutput(i=getattr(dfi.p0, dfi_name)[i], o=pad[i])

        dq_i = Signal(databits)   # DQ captured by the input registers (IOB).
        for i in range(len(pads.dq)):
            self.specials += SDRTristate(
                io = pads.dq[i],
                o  = dfi.p0.wrdata[i],
                oe = dfi.p0.wrdata_en,
                i  = dq_i[i],
            )
        if with_dm:
            for i in range(len(pads.dm)):
                self.specials += SDROutput(i=dfi.p0.wrdata_en & dfi.p0.wrdata_mask[i], o=pads.dm[i])

        # Read data: dq_i delayed by max_extra - rdly cycles (+ 1, the output register), so the
        # controller, max_extra + 1 cycles later than with GENSDRPHY, takes what GENSDRPHY would
        # have taken rdly cycles later.
        line = [dq_i]
        for k in range(max_extra):
            r = Signal(databits)
            self.sync += r.eq(line[-1])
            line.append(r)
        taps = Array(line[max_extra - k] for k in range(max_extra + 1))
        self.sync += dfi.p0.rddata.eq(taps[self.rdly.storage])

        # rddata_valid (DFII software reads): rddata_en delayed by read_latency, as GENSDRPHY.
        rddata_en = Signal(self.settings.read_latency)
        self.sync += rddata_en.eq(Cat(dfi.p0.rddata_en, rddata_en))
        self.sync += dfi.p0.rddata_valid.eq(rddata_en[-1])


def iob_constraints(platform, name="sdram"):
    """Vivado: put the SDRAM output and output-enable registers in the IOBs (same clock-to-pad
    delay on every pin)."""
    ports = " ".join(f"{name}_{p}" for p in ("a[*]", "ba[*]", "ras_n", "cas_n", "we_n", "dq[*]"))
    platform.add_platform_command("set_property IOB TRUE [get_ports {{" + ports + "}}]")   # {{: LiteX .format()s it.


def use_sdr_init_without_test_mode():
    """Replace LiteDRAM's SDR init sequence (BIOS sdram_phy.h) by the datasheet's power-up sequence.

    LiteDRAM starts with "Load Mode Register / Reset DLL" (A8 = 1), taken from DDR: an SDR SDRAM has
    no DLL, and on the M12L64322A A8/A7 = 10 selects a reserved (vendor test) mode; its datasheet
    (ESMT M12L64322A(2S), p. 9 and 11) asks for A7~A9, A10 and BA0~BA1 low, and for: 200 us of NOP
    with the clock running, precharge all, 2 or more auto refreshes, then the mode register set.
    """
    import litedram.init as init
    cmds = init.cmds
    from migen.fhdl.bitcontainer import log2_int

    def get_sdr_phy_init_sequence(phy_settings, timing_settings):
        cl = phy_settings.cl
        bl = phy_settings.nphases
        mr = log2_int(bl) + (cl << 4)            # A9 (write burst) = 0, A8/A7 (test mode) = 0.
        return [
            ("Bring CKE high (200 us of NOP)", 0x0000, 0, cmds["CKE"],           20000),
            ("Precharge All",                  0x0400, 0, cmds["PRECHARGE_ALL"], 4),
            ("Auto Refresh",                   0x0,    0, cmds["AUTO_REFRESH"],  10),
            ("Auto Refresh",                   0x0,    0, cmds["AUTO_REFRESH"],  10),
            ("Load Mode Register / CL={0:d}, BL={1:d}".format(cl, bl), mr, 0, cmds["MODE_REGISTER"], 200),
        ], None

    init.get_sdr_phy_init_sequence = get_sdr_phy_init_sequence


from litedram.modules import M12L64322A, _TechnologyTimings, _SpeedgradeTimings

class M12L64322A_7(M12L64322A):
    """M12L64322A with the timings of its slowest speed grade (-7, 143 MHz): the grade of the chip on
    the module is not known, and LiteDRAM's M12L64322A has the -5 ones (ESMT datasheet rev 1.0,
    p. 6: tRCD/tRP 15/18/21 ns, tRAS 40/42/42 ns, tRC = tRFC 55/60/63 ns, tRRD 10/12/14 ns for
    -5/-6/-7; tRDL = 2 CLK). At 100 MHz this costs one cycle on activates and precharges."""
    technology_timings = _TechnologyTimings(tREFI=64e6/4096, tWTR=(2, None), tCCD=(1, None), tRRD=(None, 14))
    speedgrade_timings = {"default": _SpeedgradeTimings(tRP=21, tRCD=21, tWR=(2, None), tRFC=(None, 63), tFAW=None, tRAS=42)}
