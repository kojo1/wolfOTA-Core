# wolfOTA-Core's additions to wolfBoot's secure image (FRDM-MCXN947).
#
# Read by wolfBoot's make after its own Makefile:
#   make -C <wolfBoot> -f Makefile -f <this file> O4D_C=<repo>/device/common \
#        O4D_OBJDIR=<build dir>
# so wolfBoot's final CFLAGS (target, TZ, user_settings.h) build the DICE
# layer 0 and the o4d_sec service, and their objects stay out of both
# source trees. The service is reached through wolfBoot's PSA dispatch
# (patch 0003: WOLFBOOT_PSA_EXTRA_SERVICE).

O4D_C      ?= $(error set O4D_C to wolfOTA-Core's device/common)
O4D_OBJDIR ?= $(error set O4D_OBJDIR)

# overlay/user_settings.h first: it wraps wolfBoot's include/user_settings.h
# and adds X.509 generation for the DICE certificates
CFLAGS := -I$(O4D_C)/secure/overlay $(CFLAGS) -I$(O4D_C)/secure -I$(O4D_C)/include
CFLAGS += -DO4D_SECURE_SERVICES \
          -DWOLFBOOT_PSA_PERSISTENT_KEYS -DWOLFBOOT_PSA_PS_PERSISTENT \
          -DWOLFBOOT_PS_MAX_DATA=1024 \
          -DWOLFBOOT_PSA_EXTRA_SERVICE=sec_service_call \
          -DWOLFBOOT_PSA_EXTRA_HANDLE=0x40 \
          -DWOLFBOOT_NS_RAM_END=0x2004DFFF

O4D_SEC_OBJS := $(O4D_OBJDIR)/sec_dice.o $(O4D_OBJDIR)/sec_rot.o \
                $(O4D_OBJDIR)/sec_service.o
# wolfCrypt the layer 0 needs beyond wolfBoot's set: X.509 (asn), base64
# (coding: wolfSSL's DER-to-PEM, forced on by CERT_GEN)
O4D_WC_OBJS := $(filter-out $(OBJS), \
                 $(WOLFBOOT_LIB_WOLFSSL)/wolfcrypt/src/asn.o \
                 $(WOLFBOOT_LIB_WOLFSSL)/wolfcrypt/src/coding.o)
OBJS += $(O4D_SEC_OBJS) $(O4D_WC_OBJS)

wolfboot.elf: $(O4D_SEC_OBJS) $(O4D_WC_OBJS)

$(O4D_OBJDIR)/%.o: $(O4D_C)/secure/%.c
	@mkdir -p $(O4D_OBJDIR)
	@echo "\t[CC-o4d] $@"
	$(Q)$(CC) $(CFLAGS) -c $(OUTPUT_FLAG) $@ $<
