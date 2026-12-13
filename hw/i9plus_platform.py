#
# Colorlight i9plus v6.1 (XC7A50T-FGG484) + wuxx Ext-Board (CH347 USB JTAG/UART).
#
# Pinout: https://github.com/wuxx/Colorlight-FPGA-Projects/blob/master/colorlight_i9plus_v6.1.md
#         litex-boards/platforms/colorlight_i9plus.py (C.-H. Mousset)
#
# Differences with litex-boards:
#   - The two B50612D PHYs share MDC/MDIO/RESET (G1/G2/H2): they are only declared on eth0 so that
#     both ports can be requested together without double-driving the shared pins.
#   - Bitstream: 33 MHz SPI x1 configuration clock + compression (fast boot from the MX25L128).

from litex.build.generic_platform import Pins, Subsignal, IOStandard, Misc
from litex.build.xilinx import Xilinx7SeriesPlatform
from litex.build.openfpgaloader import OpenFPGALoader

_io = [
    # Clock: 25 MHz oscillator.
    ("clk25", 0, Pins("K4"), IOStandard("LVCMOS33")),

    # Onboard LED D2.
    ("user_led", 0, Pins("A18"), IOStandard("LVCMOS33")),

    # BigPig-Bro XI050B4 / XI050AB carrier (pins from the vendor's examples, github.com/BigPig-Bro/xilinx,
    # XI050AB/all_test/src/top.xdc; silkscreen ETH0_G U7, ETH0_Y U6, ETH1_G P5, ETH1_Y T6). All active low.
    # Blue LEDs LED0-3 (above the keys SW0-3).
    ("carrier_led", 0, Pins("N14 P15 P16 R16"), IOStandard("LVCMOS33")),
    # RJ45 jack LEDs, in the order eth 0 green, eth 0 yellow, eth 1 green, eth 1 yellow. The carrier's
    # "ETH0" is the PHY on eth 1 (RGMII TX clock M6) and its "ETH1" the PHY on eth 0.
    ("eth_led", 0, Pins("P5 T6 U7 U6"), IOStandard("LVCMOS33")),
    # Keys SW0-3 (low when pressed; pulled up on the carrier, PULLUP as well).
    ("carrier_key", 0, Pins("U17 P17 V17 N17"), IOStandard("LVCMOS33"), Misc("PULLUP=TRUE")),

    # Serial: CH347 UART on the Ext-Board (connector P2, pins 23/25 -> SODIMM 41/51).
    ("serial", 0,
        Subsignal("tx", Pins("R2")),
        Subsignal("rx", Pins("T4")),
        IOStandard("LVCMOS33")
    ),

    # SPI Flash MX25L128 (x1; SCK is the configuration CCLK, driven through STARTUPE2).
    ("spiflash", 0,
        Subsignal("cs_n", Pins("T19")),
        Subsignal("mosi", Pins("P22")),
        Subsignal("miso", Pins("R22")),
        IOStandard("LVCMOS33"),
    ),

    # SDR SDRAM M12L64322A (8 MB, 32-bit). CS#/CKE tied active, DQM tied low (no byte masks!).
    ("sdram_clock", 0, Pins("E14"), IOStandard("LVCMOS33"), Misc("SLEW=FAST")),
    ("sdram", 0,
        Subsignal("a", Pins(
            "C20 C19 C13 F13 G13 G15 F14 F18 E13 E18 C14")),
        Subsignal("dq", Pins(
            "F21 E22 F20 E21 F19 D22 E19 D21 "
            "K21 L21 K22 M21 L20 M22 N20 M20 "
            "B18 D20 A19 A21 A20 B21 C22 B22 "
            "G21 G22 H20 H22 J20 J22 G20 J21")),
        Subsignal("we_n",  Pins("D17")),
        Subsignal("ras_n", Pins("A14")),
        Subsignal("cas_n", Pins("D14")),
        Subsignal("ba",    Pins("D19 B13")),
        IOStandard("LVCMOS33"),
        Misc("SLEW=FAST"),
    ),

    # RGMII Ethernet PHY 0 (U5, B50612D) -> "eth0".
    ("eth_clocks", 0,
        Subsignal("tx", Pins("A1")),
        Subsignal("rx", Pins("H4")),
        IOStandard("LVCMOS33")
    ),
    ("eth", 0,
        Subsignal("rst_n",   Pins("H2")),  # Shared by both PHYs.
        Subsignal("mdio",    Pins("G2")),  # Shared by both PHYs.
        Subsignal("mdc",     Pins("G1")),  # Shared by both PHYs.
        Subsignal("rx_ctl",  Pins("F1")),
        Subsignal("rx_data", Pins("E3 E2 E1 F3")),
        Subsignal("tx_ctl",  Pins("D1")),
        Subsignal("tx_data", Pins("B2 B1 C2 D2")),
        IOStandard("LVCMOS33")
    ),

    # RGMII Ethernet PHY 1 (U9, B50612D) -> "eth1".
    ("eth_clocks", 1,
        Subsignal("tx", Pins("M6")),
        Subsignal("rx", Pins("L3")),
        IOStandard("LVCMOS33")
    ),
    ("eth", 1,
        Subsignal("rx_ctl",  Pins("R1")),
        Subsignal("rx_data", Pins("N2 N3 P1 P2")),
        Subsignal("tx_ctl",  Pins("N5")),
        Subsignal("tx_data", Pins("M5 M2 N4 P4")),
        IOStandard("LVCMOS33")
    ),
]

class Platform(Xilinx7SeriesPlatform):
    default_clk_name   = "clk25"
    default_clk_period = 1e9/25e6

    def __init__(self, toolchain="vivado"):
        Xilinx7SeriesPlatform.__init__(self, "xc7a50tfgg484-1", _io, toolchain=toolchain)
        if toolchain == "vivado":
            self.toolchain.bitstream_commands = [
                "set_property CFGBVS VCCO [current_design]",
                "set_property CONFIG_VOLTAGE 3.3 [current_design]",
                "set_property BITSTREAM.CONFIG.SPI_BUSWIDTH 1 [current_design]",
                "set_property BITSTREAM.CONFIG.CONFIGRATE 33 [current_design]",
                "set_property BITSTREAM.GENERAL.COMPRESS TRUE [current_design]",
            ]
            self.toolchain.additional_commands = [
                "write_cfgmem -force -format bin -interface spix1 -size 16 "
                "-loadbit \"up 0x0 {build_name}.bit\" -file {build_name}.bin"
            ]

    def create_programmer(self):
        return OpenFPGALoader(cable="ch347_jtag", fpga_part="xc7a50tfgg484")

    def do_finalize(self, fragment):
        Xilinx7SeriesPlatform.do_finalize(self, fragment)
        self.add_period_constraint(self.lookup_request("clk25", loose=True), 1e9/25e6)
