# Bare-metal benchmark: make BUILD_DIR=<LiteX build dir> (needs its software/ and csr.json).
BUILD_DIR ?= ../../../build/sim-bm
include $(BUILD_DIR)/software/include/generated/variables.mak
include $(SOC_DIRECTORY)/software/common.mak

CORE    = ../../proxy/core
COMMON  = ../common
GEN     = $(BUILD_DIR)/proxy-gen
OBJECTS = crt0.o main.o platform.o pc_crypto.o pc_aead.o proto_ss.o pc_registry.o
CFLAGS += -O2 -I$(CORE) -I$(GEN) -fno-strict-aliasing

COMMA = ,
REGULAR_LIBS = $(filter-out $(ALWAYS_LINK_LIBS),$(LIBS))
ALWAYS_LINK_LIBFLAGS = $(if $(ALWAYS_LINK_LIBS),-Wl$(COMMA)--whole-archive $(ALWAYS_LINK_LIBS:lib%=-l%) -Wl$(COMMA)--no-whole-archive)

all: bench.bin

$(GEN)/pc_hw_regs.h: $(BUILD_DIR)/csr.json ../../proxy/gen_hw_regs.py
	mkdir -p $(GEN)
	python3 ../../proxy/gen_hw_regs.py $< $@

main.o pc_aead.o: $(GEN)/pc_hw_regs.h

%.bin: %.elf
	$(OBJCOPY) -O binary $< $@

bench.elf: $(OBJECTS) $(COMMON)/linker.ld
	$(CC) $(LDFLAGS) -T $(COMMON)/linker.ld -N -o $@ $(OBJECTS) \
		$(PACKAGES:%=-L$(BUILD_DIR)/software/%) \
		-Wl,--start-group $(REGULAR_LIBS:lib%=-l%) $(ALWAYS_LINK_LIBFLAGS) -Wl,--end-group \
		-Wl,--gc-sections -Wl,-Map,$@.map

VPATH = $(CORE):$(COMMON):$(CPU_DIRECTORY)

%.o: %.c
	$(compile)
%.o: %.S
	$(assemble)

clean:
	$(RM) $(OBJECTS) bench.elf bench.bin *.d *.map

.PHONY: all clean
