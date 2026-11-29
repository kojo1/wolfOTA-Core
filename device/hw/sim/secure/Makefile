# wolfOTA-Core sim: the secure world (o4d-secure).
#
# Built from wolfBoot's sources with wolfBoot's crypto configuration
# (include/user_settings.h with WOLFCRYPT_TZ_PSA / WOLFCRYPT_SECURE_MODE, the
# flags options.mk adds for it), the sim target's flags, and the DICE layer 0
# of wolfOTA-Core (device/common/secure). The wolfBoot tree must have been
# built for the sim target first (include/target.h, test-app/libwolfboot.o).
#
#   make WOLFBOOT=/work/deps/wolfboot OUT=/work/build/sim/o4d-secure

WOLFBOOT ?= ../../../../deps/wolfboot
C        ?= ../../../common
OUT      ?= o4d-secure
OBJDIR   ?= obj
CC       ?= gcc

WOLFSSL  = $(WOLFBOOT)/lib/wolfssl
WOLFPSA  = $(WOLFBOOT)/lib/wolfPSA
WOLFCOSE = $(WOLFBOOT)/lib/wolfCOSE

# sim target (wolfBoot's own flags for TARGET=sim, SIGN=ECC384, HASH=SHA384)
WB_DEFS  = -D__WOLFBOOT -DFILL_BYTE=0xFF -DWOLFBOOT_HASH_SHA384 -DWOLFBOOT_SIGN_ECC384 \
           -DWOLFSSL_USER_SETTINGS -DARCH_FLASH_OFFSET=0x0 -DARCH_SIM -DTARGET_sim \
           -DWOLFBOOT_ARCH_sim -DWOLFBOOT_USE_STDLIBC -DIMAGE_HEADER_SIZE=512 \
           -DWOLFBOOT_ORIGIN=0x0
# WOLFCRYPT_TZ_PSA (options.mk)
PSA_DEFS = -DWOLFCRYPT_TZ_PSA -DWOLFCRYPT_SECURE_MODE -DWOLFSSL_PSA_ENGINE \
           -DWC_ALLOW_ECC_ZERO_HASH -DWOLFSSL_AES_TOUCH_LINES \
           -DNO_DES3 -DNO_DES3_TLS_SUITES -DWOLFCOSE_LEAN -DWOLFCOSE_ENABLE_EXT_SIGN \
           -DWOLFPSA_CUSTOM_STORE
# wolfOTA-Core's wolfBoot patches (device/common/wolfboot): persistent keys
# and Protected Storage, the o4d_sec service (handle O4D_SEC_HANDLE)
O4D_DEFS = -DWOLFBOOT_PSA_PERSISTENT_KEYS -DWOLFBOOT_PSA_PS_PERSISTENT \
           -DWOLFBOOT_PS_MAX_DATA=1024 \
           -DWOLFBOOT_PSA_EXTRA_SERVICE=sec_service_call -DWOLFBOOT_PSA_EXTRA_HANDLE=0x40
# overlay/user_settings.h wraps wolfBoot's and adds what the DICE layer 0 needs
INCS     = -I$(C)/secure/overlay -I. -I.. -I$(C)/secure -I$(C)/include \
           -I$(WOLFBOOT) -I$(WOLFBOOT)/include -I$(WOLFSSL) \
           -I$(WOLFPSA) -I$(WOLFPSA)/wolfpsa -I$(WOLFCOSE)/include
CFLAGS  ?= -Os -Wall -Wno-unused-parameter
CFLAGS  += -fno-pie $(WB_DEFS) $(PSA_DEFS) $(O4D_DEFS) $(INCS)

# what options.mk links for WOLFCRYPT_TZ_PSA, plus asn/coding for layer 0
WOLFCRYPT_SRC = aes asn chacha chacha20_poly1305 cmac coding cryptocb dh ecc error \
                hash hmac kdf logging memory poly1305 pwdbased random rsa sha sha256 \
                sha512 signature sp_int sp_c32 sp_c64 sp_arm64 sp_x86_64 wc_encrypt \
                wc_port wolfmath
WB_SRC   = $(WOLFBOOT)/src/arm_tee_psa_ipc.c $(WOLFBOOT)/src/dice/dice.c
SRCS     = sim_secure_main.c sim_psa_store.c $(C)/secure/sec_dice.c $(C)/secure/sec_rot.c \
           $(C)/secure/sec_service.c

# wolfPSA without its own stores (WOLFPSA_CUSTOM_STORE: sim_psa_store.c)
WOLFPSA_SRC = $(filter-out $(WOLFPSA)/src/psa_store_posix.c $(WOLFPSA)/src/psa_store_zephyr.c, \
                $(wildcard $(WOLFPSA)/src/*.c))

OBJS = $(patsubst %.c,$(OBJDIR)/%.o,$(notdir $(SRCS))) \
       $(patsubst %.c,$(OBJDIR)/wb_%.o,$(notdir $(WB_SRC))) \
       $(patsubst %,$(OBJDIR)/wc_%.o,$(WOLFCRYPT_SRC)) \
       $(patsubst $(WOLFPSA)/src/%.c,$(OBJDIR)/psa_%.o,$(WOLFPSA_SRC)) \
       $(patsubst $(WOLFCOSE)/src/%.c,$(OBJDIR)/cose_%.o,$(wildcard $(WOLFCOSE)/src/*.c))

# sim HAL (flash file mapping) and libwolfboot (header parsing) from the
# wolfBoot sim build
WB_OBJS = $(WOLFBOOT)/hal/sim.o $(WOLFBOOT)/test-app/libwolfboot.o

$(OUT): $(OBJS)
	$(CC) -static -o $@ $(OBJS) $(WB_OBJS) -lm

$(OBJDIR)/%.o: %.c
	@mkdir -p $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OBJDIR)/%.o: $(C)/secure/%.c
	@mkdir -p $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OBJDIR)/wb_%.o: $(WOLFBOOT)/src/%.c
	@mkdir -p $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OBJDIR)/wb_%.o: $(WOLFBOOT)/src/dice/%.c
	@mkdir -p $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OBJDIR)/wc_%.o: $(WOLFSSL)/wolfcrypt/src/%.c
	@mkdir -p $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OBJDIR)/psa_%.o: $(WOLFPSA)/src/%.c
	@mkdir -p $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OBJDIR)/cose_%.o: $(WOLFCOSE)/src/%.c
	@mkdir -p $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -rf $(OBJDIR) $(OUT)

.PHONY: clean
