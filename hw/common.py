#
# Shared configuration of the i9plus router SoC (used by the board target and the simulation, so
# both run the very same CPU, cache hierarchy and memory map).
#

from litex.soc.cores.cpu.vexriscv_smp import VexRiscvSMP
from litex.soc.integration.soc import SoCRegion

# CPU ----------------------------------------------------------------------------------------------
#
# VexRiscv-SMP, single hart, RV32IMAC + Sv32 MMU (Linux capable).
# - 16 KB / 4-way L1 I$ and D$ (4 KB per way = page size, required by the VIPT caches + MMU).
# - 8-entry fully associative I/D TLBs (hardware page walker): fewer refills for the network stack.
# - RVC: ~25% denser code -> more of the kernel hot path fits in the I$ and in the 8 MB of RAM.
# - Wishbone memory interface: CPU -> 64 KB write-back L2 -> LiteDRAM. The board's SDRAM has its
#   DQM pins tied low (no byte masks): the L2 only writes full lines to the SDRAM, so sub-word
#   stores are merged in the L2 and never reach the DRAM as partial writes.

CPU_CONFIG = dict(
    cpu_count            = 1,
    icache_size          = 16384,
    icache_ways          = 4,
    icache_width         = 32,
    dcache_size          = 16384,
    dcache_ways          = 4,
    dcache_width         = 32,
    itlb_size            = 8,
    dtlb_size            = 8,
    with_rvc             = True,
    with_fpu             = False,
    wishbone_memory      = True,
    coherent_dma         = False,
    hardware_breakpoints = 0,
    out_of_order_decoder = True,
)

def configure_cpu():
    for k, v in CPU_CONFIG.items():
        setattr(VexRiscvSMP, k, v)

# Memory map / Linux layout (8 MB SDRAM at 0x4000_0000) --------------------------------------------
#
#   0x4000_0000  Linux kernel Image (+ built-in initramfs)  <- must be the start of RAM on RV32
#   0x4077_0000  Device tree blob (64 KB slot)
#   0x4078_0000  OpenSBI fw_jump (512 KB: 165 KB of code, its RW data is aligned to +256 KB)
#   0x4080_0000  end of RAM
#
# linux.bin (sw/bootimg) is loaded at 0x4000_0000 by any BIOS boot method (serial, TFTP, SPI flash)
# and starts with a small relocating loader that puts the 3 parts above at their final address.

MAIN_RAM_BASE    = 0x4000_0000
MAIN_RAM_SIZE    = 0x0080_0000
DTB_ADDR         = 0x4077_0000
OPENSBI_ADDR     = 0x4078_0000
OPENSBI_SIZE     = 0x0008_0000

# SPI flash layout (16 MB MX25L128).
FLASH_BITSTREAM_OFFSET = 0x0000_0000   # Compressed bitstream (< 2.2 MB).
FLASH_LINUX_OFFSET     = 0x0040_0000   # linux.bin with LiteX flash header (length + CRC32).

# Integrated memories.
ROM_SIZE   = 0x1_0000  # 64 KB BIOS.
SRAM_SIZE  = 0x2000    # 8 KB (BIOS data/stack, then the linux.bin loader).
L2_SIZE    = 0x1_0000  # 64 KB write-back L2.

# Ethernet MACs: more RX slots absorb bursts while the CPU copies frames out.
ETH_RX_SLOTS = 4
ETH_TX_SLOTS = 4

# Network defaults (BIOS TFTP boot on the LAN port).
LAN_BIOS_IP   = "192.168.10.50"
LAN_TFTP_IP   = "192.168.10.100"

def fixup_opensbi_region(soc):
    """The VexRiscv-SMP wrapper reserves OpenSBI at main_ram + 15 MB (beyond our 8 MB): move it to
    the top of our RAM so that the generated DTS reserves the right range."""
    regions = soc.bus.regions
    if "opensbi" in regions:
        regions.pop("opensbi")
    soc.bus.add_region("opensbi", SoCRegion(origin=OPENSBI_ADDR, size=OPENSBI_SIZE,
        cached=True, linker=True))

def add_common_constants(soc):
    soc.add_constant("LINUX_DTB_ADDR",     DTB_ADDR)
    soc.add_constant("LINUX_OPENSBI_ADDR", OPENSBI_ADDR)

# Hardware crypto ------------------------------------------------------------------------------------

AEAD_BUF_BASE = 0x8200_0000   # Uncached IO region.
AEAD_BUF_SIZE = 0x2000        # 8 KB in-place buffer.

def add_crypto(soc):
    """ChaCha20-Poly1305 AEAD engine (CSRs "aead").
    With a coherent DMA bus (VexiiRiscv): DMA engine reading/writing main memory directly, plus an
    AES-GCM DMA engine (CSRs "aesgcm", same command model).
    Otherwise: engine with an 8 KB buffer at AEAD_BUF_BASE that the CPU fills/drains."""
    if hasattr(soc, "dma_bus"):
        from crypto.chacha20poly1305_dma import ChaCha20Poly1305DMA
        from crypto.aesgcm_dma import AESGCMDMA
        soc.aead = ChaCha20Poly1305DMA()
        soc.dma_bus.add_master(name="aead_rd", master=soc.aead.rd_bus)
        soc.dma_bus.add_master(name="aead_wr", master=soc.aead.wr_bus)
        soc.add_constant("AEAD_DMA")
        soc.add_constant("AEAD_ONESHOT")     # UPDATE with control.auto: INIT + UPDATE + FINAL.
        soc.add_constant("AEAD_UNALIGNED")   # Both engines: SRC / DST at any byte address.
        soc.aesgcm = AESGCMDMA()
        soc.dma_bus.add_master(name="aesgcm_rd", master=soc.aesgcm.rd_bus)
        soc.dma_bus.add_master(name="aesgcm_wr", master=soc.aesgcm.wr_bus)
    else:
        from crypto.chacha20poly1305 import ChaCha20Poly1305
        soc.aead = ChaCha20Poly1305(buf_size=AEAD_BUF_SIZE)
        soc.bus.add_slave("aead", soc.aead.bus, SoCRegion(origin=AEAD_BUF_BASE, size=AEAD_BUF_SIZE,
            cached=False))

# SPI flash areas used by the router firmware ------------------------------------------------------

def add_flash_layout(soc, config_offset, config_size, ruledb_offset, ruledb_size):
    """Flash offsets of the configuration (rewritten by the firmware: 4 KiB sector erase + page
    program through the LiteSPI master) and of the rule database (read in place)."""
    soc.add_constant("FLASH_CONFIG_OFFSET", config_offset)
    soc.add_constant("FLASH_CONFIG_SIZE",   config_size)
    soc.add_constant("FLASH_RULEDB_OFFSET", ruledb_offset)
    soc.add_constant("FLASH_RULEDB_SIZE",   ruledb_size)

# Memory write guard -------------------------------------------------------------------------------

def add_memguard(soc):
    """Count CPU memory-bus writes with partial byte strobes. The board's SDRAM has no data masks
    (DQM tied low): such writes would corrupt neighbouring bytes, so the counter must stay at 0
    (checked by the firmware/simulation). Only for CPUs with a direct memory bus (VexiiRiscv)."""
    from migen import Signal, If
    from litex.gen import LiteXModule
    from litex.soc.interconnect import axi
    from litex.soc.interconnect.csr import CSRStatus
    buses = [b for b in getattr(soc.cpu, "memory_buses", []) if isinstance(b, axi.AXIInterface)]
    if not buses:
        return
    class MemGuard(LiteXModule):
        def __init__(self, bus):
            self._partial = CSRStatus(32, description="Partial-strobe memory writes (must be 0).")
            self._writes  = CSRStatus(32, description="Memory write beats.")
            full = (1 << len(bus.w.strb)) - 1
            self.sync += If(bus.w.valid & bus.w.ready,
                self._writes.status.eq(self._writes.status + 1),
                If(bus.w.strb != full, self._partial.status.eq(self._partial.status + 1)),
            )
    soc.memguard = MemGuard(buses[0])

# SDRAM with read-modify-write -----------------------------------------------------------------------

def add_sdram_guarded(soc, name, phy, module, size, l2_cache_size):
    """add_sdram(), but the CPU direct memory bus goes through LiteDRAM's AXI front end with
    read-modify-write: the board's SDRAM has no byte masks (DQM tied low) and VexiiRiscv's memory
    bus does issue some partial writes (seen by memguard in simulation). A monitor on the native
    port counts partial writes that would still reach the SDRAM ("unsafe", must stay 0).
    CPUs without a direct memory bus keep LiteX's L2 path, which only writes full lines."""
    if getattr(soc.cpu, "name", "") != "vexiiriscv":   # VexRiscv-SMP: wishbone memory + LiteX L2.
        soc.add_sdram(name, phy=phy, module=module, size=size, l2_cache_size=l2_cache_size)
        return
    from migen import Signal, If
    from litex.gen import LiteXModule
    from litex.soc.interconnect.csr import CSRStatus
    from litedram.frontend.axi import LiteDRAMAXI2Native
    soc.add_sdram(name, phy=phy, module=module, size=size, with_soc_interconnect=False)
    sdram = getattr(soc, name)
    soc.bus.add_region("main_ram", SoCRegion(origin=soc.mem_map["main_ram"], size=size, mode="rwx"))
    soc.cpu.add_memory_buses(address_width=32, data_width=sdram.crossbar.controller.data_width)
    assert len(soc.cpu.memory_buses) == 1
    port = sdram.crossbar.get_port()
    soc.submodules += LiteDRAMAXI2Native(
        axi                    = soc.cpu.memory_buses[0],
        port                   = port,
        base_address           = soc.bus.regions["main_ram"].origin,
        with_read_modify_write = True,
    )
    class NativeWriteMonitor(LiteXModule):
        def __init__(self, port):
            self._unsafe = CSRStatus(32, description="Partial writes reaching the SDRAM (must be 0).")
            full = 2**len(port.wdata.we) - 1
            self.sync += If(port.wdata.valid & port.wdata.ready & (port.wdata.we != full),
                self._unsafe.status.eq(self._unsafe.status + 1))
    soc.memmon = NativeWriteMonitor(port)

# Ethernet MACs ------------------------------------------------------------------------------------

ETH_NBUFS = 128   # DMA RX buffers per MAC (2 KB each).

def add_eth(soc, index, phy, phy_cd, with_timing_constraints=True, fastpath=False, **kwargs):
    """MAC `index` (0: LAN, 1: WAN). With a coherent DMA bus (VexiiRiscv): MAC + DMA + checksum
    offload (ethdma.py, CSRs "ethdma<index>"); otherwise LiteEth's SRAM-slot MAC ("ethmac",
    "ethmac1": BIOS TFTP and Linux liteeth driver). fastpath: room for the NAT fast path between the
    two MACs (add_natfast must then be called)."""
    if hasattr(soc, "dma_bus"):
        from migen import ClockDomainsRenamer
        from ethdma import EthDMA
        name = f"ethdma{index}"
        mac = ClockDomainsRenamer({"eth_tx": phy_cd + "_tx", "eth_rx": phy_cd + "_rx"})(
            EthDMA(phy, nbufs=ETH_NBUFS, fastpath=fastpath))
        soc.add_module(name=name, module=mac)
        soc.dma_bus.add_master(name=f"{name}_rx", master=mac.rx_bus)
        soc.dma_bus.add_master(name=f"{name}_tx", master=mac.tx_bus)
        if index == 0:
            soc.add_constant("ETHDMA_NBUFS", ETH_NBUFS)
        if with_timing_constraints:
            soc.add_ethernet_timing_constraints(phy)
    else:
        soc.add_ethernet(name="ethmac" if index == 0 else f"ethmac{index}", phy=phy, phy_cd=phy_cd,
            nrxslots=ETH_RX_SLOTS, ntxslots=ETH_TX_SLOTS,
            with_timing_constraints=with_timing_constraints, **kwargs)

def add_natfast(soc, enable=True):
    """NAT fast path between ethdma0 (LAN) and ethdma1 (WAN) (natfast.py, CSRs "natfast"); without
    it, frames go straight from the receive FIFOs to the RX DMAs."""
    m = [getattr(soc, "ethdma0", None), getattr(soc, "ethdma1", None)]
    if None in m or not hasattr(m[0], "fast_tx"):
        return
    if not enable:
        for e in m:
            soc.comb += e.rx.frames_out.connect(e.rx.frames_in)
        return
    from natfast import NATFastpath
    soc.natfast = nf = NATFastpath()
    for i, e in enumerate(m):
        soc.comb += [
            e.rx.frames_out.connect(nf.sink[i]),
            nf.to_cpu[i].connect(e.rx.frames_in),
            nf.to_tx[i].connect(e.fast_tx),
        ]

# DMA copy engine ----------------------------------------------------------------------------------

def add_dmacopy(soc):
    """memcpy through the coherent DMA port (VexiiRiscv only): the firmware's memcpy uses it for
    large copies between RAM buffers."""
    if not hasattr(soc, "dma_bus"):
        return
    from dmacopy import DMACopy
    soc.dmacopy = DMACopy()
    soc.dma_bus.add_master(name="dmacopy_rd", master=soc.dmacopy.rd_bus)
    soc.dma_bus.add_master(name="dmacopy_wr", master=soc.dmacopy.wr_bus)
