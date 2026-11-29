# wolfOTA-Core sim: the non-secure application (o4d), a wolfBoot sim image.
#
# Links the portable application (device/common/ns), wolfBoot's PSA client
# (zephyr/src/arm_tee_crypto_api.c, arm_tee_attest_api.c, arm_tee_ps_api.c -
# unchanged), the sim platform (sim_platform.c) and the sim's psa_call()
# (sim_psa_call.c) against the device SDK (wolfSSL +
# wolfCert). It may reach the secure side only through psa_call():
# "check-boundary" fails the build otherwise.
#
#   make WOLFBOOT=/work/deps/wolfboot OUT=/work/build/sim/o4d.elf

WOLFBOOT ?= ../../../../deps/wolfboot
SDK      ?= /opt/o4d-sdk
C        ?= ../../../common
OUT      ?= o4d.elf
OBJDIR   ?= obj
CC       ?= gcc

# PSA headers: wolfBoot's client headers first, then wolfPSA's psa/crypto.h
# (types only; the implementation is on the secure side)
CFLAGS  ?= -Os -ffunction-sections -fdata-sections -Wall -Wextra -Wno-unused-parameter
CFLAGS  += -fno-pie -I$(C)/ns -I$(C)/include -I.. \
           -I$(WOLFBOOT)/zephyr/include -I$(WOLFBOOT)/lib/wolfPSA/wolfpsa \
           -I$(SDK)/include
LDLIBS   = $(SDK)/lib/libwolfcert.a $(SDK)/lib/libwolfssl.a -lm

APP_SRC  = o4d_main.c o4d_key.c o4d_csr.c o4d_nonce.c o4d_util.c o4d_transport.c \
           o4d_sec_client.c sim_platform.c
PSA_SRC  = arm_tee_crypto_api.c arm_tee_attest_api.c arm_tee_ps_api.c
APP_OBJS = $(addprefix $(OBJDIR)/,$(APP_SRC:.c=.o))
PSA_OBJS = $(addprefix $(OBJDIR)/,$(PSA_SRC:.c=.o) sim_psa_call.o)

$(OUT): $(APP_OBJS) $(PSA_OBJS) check-boundary
	$(CC) -static -Wl,--gc-sections -o $@ $(APP_OBJS) $(PSA_OBJS) $(LDLIBS)
	strip $@

# The application reaches the secure side only through psa_call(): every
# psa_* symbol it needs must come from wolfBoot's PSA client, the o4d_sec
# client or sim_psa_call.c - nothing else of the secure side is linked.
check-boundary: $(APP_OBJS) $(PSA_OBJS)
	@nm -u --format=just-symbols $(APP_OBJS) | sort -u > $(OBJDIR)/app.undef
	@nm --defined-only --format=just-symbols $(PSA_OBJS) $(OBJDIR)/o4d_sec_client.o | sort -u > $(OBJDIR)/psa.def
	@grep -E '^(psa_|o4d_sec_)' $(OBJDIR)/app.undef | grep -v -x -f $(OBJDIR)/psa.def > $(OBJDIR)/bad || true
	@if [ -s $(OBJDIR)/bad ]; then echo "secure API outside psa_call():"; cat $(OBJDIR)/bad; exit 1; fi
	@echo "boundary OK: $$(grep -E '^(psa_|o4d_sec_)' $(OBJDIR)/app.undef | tr '\n' ' ')"

$(OBJDIR)/%.o: $(C)/ns/%.c
	@mkdir -p $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OBJDIR)/%.o: $(WOLFBOOT)/zephyr/src/%.c
	@mkdir -p $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OBJDIR)/%.o: %.c
	@mkdir -p $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJDIR)/*.o $(OBJDIR)/app.undef $(OBJDIR)/psa.def $(OBJDIR)/bad $(OUT)

.PHONY: clean check-boundary
