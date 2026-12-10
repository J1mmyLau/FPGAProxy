#!/usr/bin/env python3
# Reads the simulated SPI flash (sim_router's setup) through the LiteSPI memory map and checks the
# words against the init bytes; then erases + programs through the master, as the firmware does.
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from migen import *
from migen.sim import run_simulation
from litespi import LiteSPI
from litespi.phy.generic import LiteSPIPHY
from litespi.spi_nor_flash_module import SpiNorFlashModule
from litespi.ids import SpiNorFlashManufacturerIDs
from litespi.opcodes import SpiNorFlashOpCodes as Codes
from spinor_model import SPINORFlashModel

class SimFlash(SpiNorFlashModule):
    manufacturer_id = SpiNorFlashManufacturerIDs.NONJEDEC
    device_id = 0x6464; name = "simflash64k"
    total_size = 65536; page_size = 256; total_pages = 256
    supported_opcodes = [Codes.READ_1_1_1, Codes.PP_1_1_1]
    dummy_bits = 0

class DUT(Module):
    def __init__(self, init, divisor, master=False):
        flash = SimFlash(Codes.READ_1_1_1, program_cmd=Codes.PP_1_1_1)
        pads = Record([("clk", 1), ("cs_n", 1), ("mosi", 1), ("miso", 1)])
        self.submodules.phy = phy = LiteSPIPHY(pads, flash, device="sim", default_divisor=divisor, cs_delay=0)
        self.submodules.spi = LiteSPI(phy=phy, with_master=master, with_csr=False, mmap_endianness="little")
        self.submodules.model = SPINORFlashModel(pads=pads, flash=flash, init=init, with_program=True)

init = list(open(sys.argv[1], "rb").read()) if len(sys.argv) > 1 else list(range(256))
for divisor in (4,):
    dut = DUT(init, divisor)
    got = []
    def gen():
        for a in (0, 1, 2, 3, 16):
            got.append((yield from dut.spi.bus.read(a)))
    run_simulation(dut, gen())
    exp_le = [int.from_bytes(bytes(init[4*a:4*a+4]), "little") for a in (0, 1, 2, 3, 16)]
    exp_be = [int.from_bytes(bytes(init[4*a:4*a+4]), "big") for a in (0, 1, 2, 3, 16)]
    print("divisor", divisor, "got", [hex(x) for x in got])
    print("  little-endian expected", [hex(x) for x in exp_le], "OK" if got == exp_le else "")
    print("  big-endian expected   ", [hex(x) for x in exp_be], "OK" if got == exp_be else "")

# The firmware's write sequence (flash.c) through the master, then reads through the memory map.
def master_test(divisor):
    dut = DUT(init, divisor, master=True)
    m = dut.spi.master
    res = {}
    def csr_rxtx_write(v):
        while not ((yield m._status.status) & 1): yield
        yield m._rxtx.r.eq(v); yield m._rxtx.re.eq(1); yield
        yield m._rxtx.re.eq(0); yield
    def xfer(b):
        yield from csr_rxtx_write(b)
        while not ((yield m._status.status) & 2): yield
        v = (yield m._rxtx.w)
        yield m._rxtx.we.eq(1); yield
        yield m._rxtx.we.eq(0); yield
        return v
    def begin():
        yield m._phyconfig.storage.eq(8 | (1 << 8) | (1 << 16))
        yield m._cs.storage.eq(1); yield
    def end():
        yield m._cs.storage.eq(0)
        for _ in range(8): yield
    def cmd(op, a):
        for b in (op, (a >> 16) & 255, (a >> 8) & 255, a & 255): yield from xfer(b)
    def rdsr():
        yield from begin()
        yield from xfer(5); yield from xfer(0); yield from xfer(0); s = yield from xfer(0)
        yield from end(); return s
    def wait_ready():
        n = 0
        while (yield from rdsr()) & 1: n += 1
        return n
    def gen():
        a, data = 0x8000, [(i * 7 + 3) & 255 for i in range(300)]
        res["before"] = (yield from dut.spi.bus.read(a >> 2))
        yield from begin(); yield from xfer(6); yield from end()               # WREN
        yield from begin(); yield from cmd(0x20, a); yield from end()          # sector erase
        res["erase_polls"] = (yield from wait_ready())
        res["erased"] = (yield from dut.spi.bus.read((a >> 2) + 1))
        for off in (0, 256):                                                  # two pages
            chunk = data[off:off + 256]
            yield from begin(); yield from xfer(6); yield from end()
            yield from begin(); yield from cmd(0x02, a + off)
            for b in chunk: yield from xfer(b)
            yield from end()
            res.setdefault("prog_polls", []).append((yield from wait_ready()))
        yield from begin(); yield from cmd(0x03, a)                            # read back (master)
        back = []
        for _ in range(len(data)): back.append((yield from xfer(0)))
        yield from end()
        res["master_ok"] = back == data
        words = []
        for w in range(len(data) // 4):                                         # read back (mmap)
            words.append((yield from dut.spi.bus.read((a >> 2) + w)))
        res["mmap_ok"] = b"".join(x.to_bytes(4, "little") for x in words) == bytes(data[:len(words) * 4])
        res["db_word0"] = hex((yield from dut.spi.bus.read(0)))
    run_simulation(dut, gen())
    print("master divisor", divisor, res)

master_test(4)
