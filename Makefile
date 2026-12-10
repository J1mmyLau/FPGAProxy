# Colorlight i9plus RISC-V soft router: top-level build (run on the build host).
#
#   make image-docker   builder container image (once)
#   make deps           LiteX + cores into deps/ and .venv/ (once)
#   make hw             elaborate the SoC + BIOS             -> build/hw/
#   make bitstream      + Vivado                             -> build/hw/gateware/i9plus_router.{bit,bin}
#   make linux          Buildroot: kernel+rootfs, OpenSBI     -> $(BR_OUT)/images/
#   make bootimg        DTB + loader + linux.bin              -> build/images/
#   make sim            boot linux.bin on the SoC in Verilator (same CPU/L2/memory map)
#   make all            bitstream + bootimg
#
# Everything except Vivado runs inside the builder container (env/run.sh).

ROOT      := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
RUN       := $(ROOT)/env/run.sh
VIVADO    := $(ROOT)/env/vivado.sh
HW_OUT    := $(ROOT)/build/hw
IMG_OUT   := $(ROOT)/build/images
BR_SRC    := $(ROOT)/deps/buildroot
BR_EXT    := $(ROOT)/sw/buildroot
BR_OUT    ?= /tmp/$(USER)-i9router-br
BR_DL     ?= $(ROOT)/build/br-dl
JOBS      ?= $(shell nproc)
BR_VERSION ?= 2026.02.3
CROSS     ?= riscv64-unknown-elf-

# The Buildroot output tree lives outside $HOME: mount it in every container step.
export BUILD_SCRATCH := $(BR_OUT)

SYS_CLK_FREQ ?= 100e6
HW_ARGS   ?= --sys-clk-freq=$(SYS_CLK_FREQ)

.PHONY: all image-docker deps hw bitstream linux linux-config bootimg dtb loader sim bench clean help

all: bitstream bootimg

help:
	@sed -n '2,13p' $(ROOT)/Makefile

image-docker:
	docker build -t fpga-linux-builder:latest $(ROOT)/env

deps:
	$(RUN) $(ROOT)/env/setup-deps.sh
	cd $(ROOT)/deps && [ -d buildroot ] || git clone -q --depth 1 -b $(BR_VERSION) \
		https://github.com/buildroot/buildroot.git buildroot

# Hardware ----------------------------------------------------------------------------------------

hw:
	$(RUN) python3 $(ROOT)/hw/i9plus_router.py --output-dir=$(HW_OUT) $(HW_ARGS)
	@# Cache the generated CPU netlist next to the prebuilt ones (no sbt needed afterwards).
	$(RUN) sh -c 'cp -n $(HW_OUT)/gateware/VexRiscvLitexSmpCluster_*.v \
		$$(python3 -c "import pythondata_cpu_vexriscv_smp as p; print(p.data_location)")/ || true'

bitstream: hw
	cd $(HW_OUT)/gateware && $(VIVADO) bash build_i9plus_router.sh > vivado.log 2>&1 \
		|| (tail -30 vivado.log; exit 1)
	@python3 $(ROOT)/scripts/report.py $(HW_OUT)/gateware

# Linux (Buildroot) -------------------------------------------------------------------------------

$(BR_OUT)/.config: $(BR_EXT)/configs/i9plus_router_defconfig
	mkdir -p $(BR_OUT) $(BR_DL)
	$(RUN) make -C $(BR_SRC) O=$(BR_OUT) BR2_EXTERNAL=$(BR_EXT) \
		BR2_DL_DIR=$(BR_DL) i9plus_router_defconfig

linux: $(BR_OUT)/.config
	$(RUN) env I9_CSR_CSV=$(HW_OUT)/csr.csv \
		make -C $(BR_OUT) BR2_DL_DIR=$(BR_DL) BR2_JLEVEL=$(JOBS)

# Regenerate sw/buildroot/board/i9plus/linux.config from linux.fragment (after `make linux`).
linux-config:
	$(RUN) $(BR_EXT)/board/i9plus/gen-linux-config.sh \
		$$(ls -d $(BR_OUT)/build/linux-6.* | head -1)

# Boot image --------------------------------------------------------------------------------------

dtb: $(HW_OUT)/csr.json
	mkdir -p $(IMG_OUT)
	$(RUN) python3 $(ROOT)/sw/dts/gen_dts.py $(HW_OUT)/csr.json -o $(IMG_OUT)/i9plus_router.dts
	$(RUN) dtc -q -O dtb -o $(IMG_OUT)/i9plus_router.dtb $(IMG_OUT)/i9plus_router.dts

loader:
	mkdir -p $(IMG_OUT)
	$(RUN) $(CROSS)gcc -march=rv32i_zicsr_zifencei -mabi=ilp32 -nostdlib -nostartfiles \
		-Wl,--no-relax -Wl,-Ttext=0 -o $(IMG_OUT)/loader.elf $(ROOT)/sw/bootimg/loader.S
	$(RUN) $(CROSS)objcopy -O binary $(IMG_OUT)/loader.elf $(IMG_OUT)/loader.bin

bootimg: dtb loader
	$(RUN) python3 $(ROOT)/sw/bootimg/mkimage.py \
		--loader  $(IMG_OUT)/loader.bin \
		--kernel  $(BR_OUT)/images/Image \
		--dtb     $(IMG_OUT)/i9plus_router.dtb \
		--opensbi $(BR_OUT)/images/fw_jump.bin \
		--output-dir $(IMG_OUT)
	@[ -f $(HW_OUT)/gateware/i9plus_router.bin ] && cp $(HW_OUT)/gateware/i9plus_router.bin \
		$(HW_OUT)/gateware/i9plus_router.bit $(IMG_OUT)/ || true

# Simulation --------------------------------------------------------------------------------------

# Pass 1 elaborates the simulated SoC (csr.json -> its own DTB, with the self-test enabled),
# pass 2 builds it with linux.bin preloaded in the SDRAM model and runs it (console on stdio).
SIM_OUT := $(ROOT)/build/sim
sim:
	$(RUN) python3 $(ROOT)/sim/sim_router.py --output-dir=$(SIM_OUT) --dts-only
	$(RUN) python3 $(ROOT)/sw/dts/gen_dts.py $(SIM_OUT)/csr.json -o $(SIM_OUT)/sim.dts \
		--bootargs-extra=i9selftest
	$(RUN) dtc -q -O dtb -o $(SIM_OUT)/sim.dtb $(SIM_OUT)/sim.dts
	$(RUN) python3 $(ROOT)/sw/bootimg/mkimage.py --loader $(IMG_OUT)/loader.bin \
		--kernel $(BR_OUT)/images/Image --dtb $(SIM_OUT)/sim.dtb \
		--opensbi $(BR_OUT)/images/fw_jump.bin --output-dir $(SIM_OUT)/images
	$(RUN) python3 $(ROOT)/sim/sim_router.py --output-dir=$(SIM_OUT) \
		--ram-init=$(SIM_OUT)/images/linux.bin $(SIM_ARGS)

# Bare-metal AEAD/Shadowsocks benchmark on the simulated SoC (software vs FPGA engine).
BENCH_CPU ?= vexriscv
BENCH_OUT ?= $(ROOT)/build/sim-bm-$(BENCH_CPU)
bench:
	$(RUN) python3 $(ROOT)/sim/sim_router.py --cpu=$(BENCH_CPU) --output-dir=$(BENCH_OUT) --dts-only
	$(RUN) make -C $(ROOT)/sw/baremetal/bench clean
	$(RUN) make -C $(ROOT)/sw/baremetal/bench BUILD_DIR=$(BENCH_OUT)
	$(RUN) python3 $(ROOT)/sim/sim_router.py --cpu=$(BENCH_CPU) --output-dir=$(BENCH_OUT) \
		--ram-init=$(ROOT)/sw/baremetal/bench/bench.bin $(SIM_ARGS)

clean:
	rm -rf $(ROOT)/build/hw $(ROOT)/build/images $(ROOT)/build/sim
