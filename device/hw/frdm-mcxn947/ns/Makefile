# wolfOTA-Core on FRDM-MCXN947: o4d, the non-secure application (bare metal).
#
# Links the portable application (device/common/ns), wolfBoot's PSA client
# (zephyr/src/arm_tee_*_api.c, wolfboot_psa_ns_api.c - unchanged) with the
# NSC import library of the secure image (src/wolfboot_tz_nsc.o), wolfIP
# (device/common/wolfip) on the board's ENET, and the device SDK (../sdk.sh).
# As in the sim, the application reaches the secure side only through
# psa_call(): "check-boundary" fails the build otherwise.
#
#   make WOLFBOOT=<wolfBoot tree> TRUST=<EST CA PEM> EST_IP=<a.b.c.d> \
#        [EST_PORT=9443] OUT=<dir> [VERSION=1]
# -> $(OUT)/o4d.elf, o4d.bin, o4d_v$(VERSION)_signed.bin

ROOT     := $(abspath ../../../..)
C        := $(ROOT)/device/common
WOLFBOOT ?= $(ROOT)/deps/wolfboot-mcxn
SDK      ?= $(ROOT)/build/mcxn/sdk
WOLFIP   ?= $(ROOT)/deps/mcxn/wolfip
OUT      ?= $(ROOT)/build/mcxn
OBJDIR   := $(OUT)/ns-obj
VERSION  ?= 1
TRUST    ?= $(error set TRUST to the EST server's CA certificate (PEM))
# the EST server's address on the board's LAN: the names are resolved by a
# build-time table (the LAN's DNS does not know them); TLS still checks the
# name in the server certificate
EST_IP   ?= $(error set EST_IP to the address of the EST server on the board's LAN)
EST_PORT ?= 9443
MCUX     ?= $(HOME)/wolfWorks/wolfBoot_OTA/nxp/frdm_mcxn947/mcuxsdk
MCUXNG   ?= $(HOME)/wolfWorks/wolfBoot_OTA/modules/hal/nxp/mcux/mcux-sdk-ng
BOARDEX  := $(MCUX)/examples/_boards/frdmmcxn947
PINMUX   := $(BOARDEX)/driver_examples/enet/txrx_transfer_rxpoll

CC       := arm-none-eabi-gcc
OBJCOPY  := arm-none-eabi-objcopy
NM       := arm-none-eabi-nm
ARCH     := -mcpu=cortex-m33 -mthumb -mfloat-abi=soft
OPT      := -Os -g -ffunction-sections -fdata-sections

MCUX_INC := -DCPU_MCXN947VDF_cm33_core0 -DDEBUG_CONSOLE_ASSERT_DISABLE=1 \
            -I$(MCUX)/devices/MCX/MCXN/MCXN947 -I$(MCUX)/devices/MCX/MCXN/MCXN947/drivers \
            -I$(MCUX)/devices/MCX/MCXN/MCXN947/../periph -I$(MCUX)/drivers/common \
            -I$(MCUX)/drivers/mcx_enet -I$(MCUX)/drivers/port -I$(MCUX)/drivers/gpio \
            -I$(MCUX)/arch/arm/CMSIS/Core/Include -I$(BOARDEX) -I$(PINMUX) \
            -I$(MCUXNG)/components/phy -I$(MCUXNG)/components/phy/device/phylan8741

# application: the public PSA headers + o4d_sec.h only (as the sim)
APP_CFLAGS := $(ARCH) $(OPT) -Wall -Wextra -Wno-unused-parameter \
            -I$(C)/ns -I$(C)/include -I$(WOLFBOOT)/zephyr/include \
            -I$(WOLFBOOT)/lib/wolfPSA/wolfpsa -I$(SDK)/include -I. -I$(OBJDIR) \
            -DO4D_EST_PORT=$(EST_PORT) -DO4D_PRINT_DEVICEID
NET_CFLAGS := $(APP_CFLAGS) -I$(C)/wolfip -I$(WOLFIP)/src -I$(WOLFIP) \
            -DO4D_STATIC_HOSTS='"est.wolfota.test=$(EST_IP)"'
BRD_CFLAGS := $(NET_CFLAGS) $(MCUX_INC) -DO4D_BUILD_EPOCH=$(shell date +%s)LL
PSA_CFLAGS := $(ARCH) $(OPT) -I$(WOLFBOOT)/zephyr/include -I$(WOLFBOOT)/include \
            -I$(WOLFBOOT)/lib/wolfPSA/wolfpsa

APP_SRC  := o4d_main.c o4d_key.c o4d_csr.c o4d_nonce.c o4d_util.c o4d_transport.c \
            o4d_sec_client.c
APP_OBJ  := $(addprefix $(OBJDIR)/,$(APP_SRC:.c=.o)) $(OBJDIR)/board.o
NET_OBJ  := $(OBJDIR)/o4d_net.o $(OBJDIR)/wolfip.o $(OBJDIR)/io_wolfip.o
BRD_OBJ  := $(OBJDIR)/net_mcxn.o $(OBJDIR)/startup_arm.o
PSA_SRC  := arm_tee_crypto_api.c arm_tee_attest_api.c arm_tee_ps_api.c \
            wolfboot_psa_ns_api.c
PSA_OBJ  := $(addprefix $(OBJDIR)/,$(PSA_SRC:.c=.o)) $(OBJDIR)/arm_tee_ns_interface_stub.o
NSC_LIB  := $(WOLFBOOT)/src/wolfboot_tz_nsc.o
MCUX_SRC := $(MCUX)/devices/MCX/MCXN/MCXN947/drivers/fsl_clock.c \
            $(MCUX)/devices/MCX/MCXN/MCXN947/drivers/fsl_reset.c \
            $(MCUX)/drivers/common/fsl_common.c $(MCUX)/drivers/common/fsl_common_arm.c \
            $(MCUX)/drivers/mcx_enet/fsl_enet.c \
            $(MCUXNG)/components/phy/device/phylan8741/fsl_phylan8741.c \
            $(PINMUX)/pin_mux.c
MCUX_OBJ := $(addprefix $(OBJDIR)/mcux_,$(notdir $(MCUX_SRC:.c=.o)))
LIBS     := $(SDK)/lib/libwolfcert.a $(SDK)/lib/libwolfssl.a -lm

all: $(OUT)/o4d_v$(VERSION)_signed.bin

$(OBJDIR):
	@mkdir -p $@

# rebuild the application when the EST server's address changes
$(OBJDIR)/.config: FORCE | $(OBJDIR)
	@echo '$(EST_IP):$(EST_PORT)' | cmp -s - $@ || echo '$(EST_IP):$(EST_PORT)' > $@
$(APP_OBJ) $(NET_OBJ): $(OBJDIR)/.config

# trust anchor: the CA of the EST server the board enrolls with
$(OBJDIR)/o4d_trust.h: $(TRUST) | $(OBJDIR)
	python3 pem2h.py $< > $@

$(OBJDIR)/%.o: $(C)/ns/%.c | $(OBJDIR)
	$(CC) $(APP_CFLAGS) -c -o $@ $<
$(OBJDIR)/board.o: board.c $(OBJDIR)/o4d_trust.h | $(OBJDIR)
	$(CC) $(BRD_CFLAGS) -c -o $@ $<
$(OBJDIR)/o4d_net.o: $(C)/wolfip/o4d_net.c | $(OBJDIR)
	$(CC) $(NET_CFLAGS) -c -o $@ $<
$(OBJDIR)/wolfip.o: $(WOLFIP)/src/wolfip.c | $(OBJDIR)
	$(CC) $(NET_CFLAGS) -w -c -o $@ $<
$(OBJDIR)/io_wolfip.o: io_wolfip.c | $(OBJDIR)
	$(CC) $(NET_CFLAGS) -c -o $@ $<
$(OBJDIR)/net_mcxn.o: net_mcxn.c | $(OBJDIR)
	$(CC) $(BRD_CFLAGS) -c -o $@ $<
$(OBJDIR)/startup_arm.o: $(WOLFBOOT)/test-app/startup_arm.c | $(OBJDIR)
	$(CC) $(ARCH) $(OPT) -DTARGET_mcxn -DCORTEX_M33 -DAPP_HAS_SYSTICK -c -o $@ $<
$(OBJDIR)/%.o: $(WOLFBOOT)/zephyr/src/%.c | $(OBJDIR)
	$(CC) $(PSA_CFLAGS) -c -o $@ $<
$(OBJDIR)/arm_tee_ns_interface_stub.o: $(WOLFBOOT)/test-app/arm_tee_ns_interface_stub.c | $(OBJDIR)
	$(CC) $(PSA_CFLAGS) -c -o $@ $<
define mcux_rule
$(OBJDIR)/mcux_$(notdir $(1:.c=.o)): $(1) | $(OBJDIR)
	$(CC) $(ARCH) $(OPT) -w $(MCUX_INC) -c -o $$@ $$<
endef
$(foreach s,$(MCUX_SRC),$(eval $(call mcux_rule,$(s))))

# The application reaches the secure side only through psa_call(): every
# psa_* / o4d_sec_* symbol it needs must come from wolfBoot's PSA client or
# the o4d_sec client - nothing else of the secure side is linked.
check-boundary: $(APP_OBJ) $(NET_OBJ) $(PSA_OBJ)
	@$(NM) -u $(APP_OBJ) $(NET_OBJ) | awk '$$1 == "U" {print $$2}' | sort -u > $(OBJDIR)/app.undef
	@$(NM) --defined-only $(PSA_OBJ) $(OBJDIR)/o4d_sec_client.o | awk 'NF == 3 {print $$3}' | sort -u > $(OBJDIR)/psa.def
	@grep -E '^(psa_|o4d_sec_)' $(OBJDIR)/app.undef | grep -v -x -f $(OBJDIR)/psa.def > $(OBJDIR)/bad || true
	@if [ -s $(OBJDIR)/bad ]; then echo "secure API outside psa_call():"; cat $(OBJDIR)/bad; exit 1; fi
	@echo "boundary OK: $$(grep -E '^(psa_|o4d_sec_)' $(OBJDIR)/app.undef | tr '\n' ' ')"

$(OUT)/o4d.elf: $(APP_OBJ) $(NET_OBJ) $(BRD_OBJ) $(PSA_OBJ) $(MCUX_OBJ) ns.ld check-boundary
	$(CC) $(ARCH) -T ns.ld -nostartfiles -Wl,--gc-sections -Wl,-Map,$(OUT)/o4d.map \
	    --specs=nosys.specs -o $@ \
	    $(APP_OBJ) $(NET_OBJ) $(BRD_OBJ) $(PSA_OBJ) $(MCUX_OBJ) $(NSC_LIB) $(LIBS)
	arm-none-eabi-size $@

$(OUT)/o4d.bin: $(OUT)/o4d.elf
	$(OBJCOPY) -O binary $< $@

$(OUT)/o4d_v$(VERSION)_signed.bin: $(OUT)/o4d.bin
	cd $(OUT) && IMAGE_HEADER_SIZE=1024 $(WOLFBOOT)/tools/keytools/sign --ecc384 --sha384 \
	    o4d.bin $(WOLFBOOT)/wolfboot_signing_private_key.der $(VERSION) >/dev/null
	@ls -l $@

clean:
	rm -rf $(OBJDIR) $(OUT)/o4d.elf $(OUT)/o4d.bin $(OUT)/o4d.map $(OUT)/o4d_v*_signed.bin

.PHONY: all clean check-boundary FORCE
