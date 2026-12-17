# Bare-metal proxy router firmware: make BUILD_DIR=<LiteX build dir> [CONFIG=config.yaml]
BUILD_DIR ?= ../../../build/sim-bm
CONFIG    ?= config.yaml
include $(BUILD_DIR)/software/include/generated/variables.mak
include $(SOC_DIRECTORY)/software/common.mak

ROOT    = $(abspath ../../..)
CORE    = ../../proxy/core
COMMON  = ../common
GEN     = $(BUILD_DIR)/proxy-gen
LWIP    = $(BUILD_DIR)/lwip
OBJDIR  = $(BUILD_DIR)/router-obj

LWIP_SRCS = core/init.c core/def.c core/dns.c core/inet_chksum.c core/ip.c core/mem.c core/memp.c \
            core/netif.c core/pbuf.c core/stats.c core/sys.c core/tcp.c core/tcp_in.c core/tcp_out.c core/tcp_cc.c \
            core/timeouts.c core/udp.c core/ipv4/acd.c core/ipv4/dhcp.c core/ipv4/etharp.c \
            core/ipv4/icmp.c core/ipv4/ip4.c core/ipv4/ip4_addr.c core/ipv4/ip4_frag.c netif/ethernet.c \
            apps/sntp/sntp.c
APP_SRCS  = main.c netif_liteeth.c netif_ethdma.c dhcpd.c dnsrelay.c proxy_lwip.c udp_proxy.c nat_icmp.c \
            tcp_nat.c control.c flash.c thermal.c probe.c x25519_hw.c sha256_hw.c rsa_hw.c portdet.c keys.c
# Protocol plug-ins compiled in (ss and vmess always; add socks5 / http when needed).
PROTOCOLS ?= ss vmess vless trojan
CORE_SRCS = pc_crypto.c pc_aes.c pc_hash.c pc_aead.c pc_x25519.c proto_ss.c proto_vmess.c pc_registry.c pc_config.c \
            $(if $(filter vless,$(PROTOCOLS)),proto_vless.c) \
            $(if $(filter trojan,$(PROTOCOLS)),proto_trojan.c pc_x509.c pc_rsa.c pc_roots.c) \
            pc_ruledb.c \
            $(if $(filter socks5 http,$(PROTOCOLS)),proto_socks.c)

OBJS = $(OBJDIR)/crt0.o $(APP_SRCS:%.c=$(OBJDIR)/%.o) $(CORE_SRCS:%.c=$(OBJDIR)/%.o) \
       $(OBJDIR)/platform.o $(OBJDIR)/config_blob.o $(LWIP_SRCS:%.c=$(OBJDIR)/lwip/%.o)

CFLAGS += $(if $(filter socks5,$(PROTOCOLS)),,-DPC_NO_SOCKS5) $(if $(filter http,$(PROTOCOLS)),,-DPC_NO_HTTP)
CFLAGS += $(if $(filter vless,$(PROTOCOLS)),,-DPC_NO_VLESS) $(if $(filter trojan,$(PROTOCOLS)),,-DPC_NO_TROJAN)
CFLAGS += -include $(COMMON)/i9_builtins.h
CFLAGS += $(EXTRA_CFLAGS)              # (A/B builds: -D overrides of the #ifndef tunables.)
CFLAGS += $(if $(PROFILE),-DI9_PROFILE) -O3 -I. -I$(CORE) -I$(GEN) -I$(LWIP)/src/include -fno-strict-aliasing -Wno-address

COMMA = ,
REGULAR_LIBS = $(filter-out $(ALWAYS_LINK_LIBS),$(LIBS))
ALWAYS_LINK_LIBFLAGS = $(if $(ALWAYS_LINK_LIBS),-Wl$(COMMA)--whole-archive $(ALWAYS_LINK_LIBS:lib%=-l%) -Wl$(COMMA)--no-whole-archive)

all: router.bin router.flash.bin

# LiteX BIOS flashboot image: length (LE32) + CRC32 (LE32) + firmware, written at 0x400000.
router.flash.bin: router.bin
	python3 -c "import sys,struct,binascii; d=open(sys.argv[1],'rb').read(); open(sys.argv[2],'wb').write(struct.pack('<II', len(d), binascii.crc32(d) & 0xffffffff) + d)" $< $@

$(LWIP)/.patched: ../lwip-patches/*.patch
	rm -rf $(LWIP) && mkdir -p $(LWIP)
	cp -r $(ROOT)/deps/lwip/src $(LWIP)/
	cd $(LWIP) && for p in $(abspath ../lwip-patches)/*.patch; do patch -p1 -s < $$p || exit 1; done
	touch $@

$(GEN)/pc_hw_regs.h: $(BUILD_DIR)/csr.json ../../proxy/gen_hw_regs.py
	mkdir -p $(GEN)
	python3 ../../proxy/gen_hw_regs.py $< $@

$(OBJDIR)/config_blob.c: $(CONFIG)
	mkdir -p $(OBJDIR)
	python3 -c "import sys; d=open(sys.argv[1],'rb').read(); print('const char i9_builtin_config[] = {' + ','.join(str(b) for b in d) + ',0};')" $< > $@

$(OBJS): $(LWIP)/.patched $(GEN)/pc_hw_regs.h lwipopts.h

$(OBJDIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) -c $(CFLAGS) $< -o $@
$(OBJDIR)/%.o: $(CORE)/%.c
	@mkdir -p $(dir $@)
	$(CC) -c $(CFLAGS) $< -o $@
$(OBJDIR)/platform.o: $(COMMON)/platform.c
	@mkdir -p $(dir $@)
	$(CC) -c $(CFLAGS) $< -o $@
$(OBJDIR)/config_blob.o: $(OBJDIR)/config_blob.c
	$(CC) -c $(CFLAGS) $< -o $@
$(OBJDIR)/crt0.o: $(CPU_DIRECTORY)/crt0.S
	@mkdir -p $(dir $@)
	$(CC) -c $(CFLAGS) $< -o $@
$(OBJDIR)/lwip/%.o: $(LWIP)/src/%.c
	@mkdir -p $(dir $@)
	$(CC) -c $(CFLAGS) -w $< -o $@

router.elf: $(OBJS) $(COMMON)/linker.ld
	$(CC) $(LDFLAGS) -T $(COMMON)/linker.ld -N -o $@ $(OBJS) \
		$(PACKAGES:%=-L$(BUILD_DIR)/software/%) \
		-Wl,--start-group $(REGULAR_LIBS:lib%=-l%) $(ALWAYS_LINK_LIBFLAGS) -Wl,--end-group \
		-Wl,--gc-sections -Wl,--wrap=uart_write -Wl,-Map,$@.map
	$(TARGET_PREFIX)size $@

%.bin: %.elf
	$(OBJCOPY) -O binary $< $@

clean:
	rm -rf $(OBJDIR) router.elf router.bin router.flash.bin router.elf.map

# Header dependencies (common.mak's -MD): a changed header rebuilds the objects that include it.
# (CFLAGS / EXTRA_CFLAGS changes do not: make clean first.)
-include $(OBJS:.o=.d)

.PHONY: all clean
