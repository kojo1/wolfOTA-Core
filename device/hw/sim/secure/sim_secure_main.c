/* wolfOTA-Core sim: the secure world as a process of its own.
 *
 * On a TrustZone MCU (MCXN947) wolfBoot stays resident in the secure world
 * with WOLFCRYPT_TZ_PSA and serves PSA Crypto (wolfPSA), PSA Initial
 * Attestation (src/dice/dice.c) and Protected Storage to the non-secure
 * application through its NSC veneers (src/arm_tee_psa_ipc.c).
 *
 * The wolfBoot sim target has no secure world, so this process plays it:
 * it links the same wolfBoot sources (arm_tee_psa_ipc.c, dice.c, wolfPSA,
 * wolfCOSE, wolfCrypt with wolfBoot's user_settings.h) plus the DICE layer 0
 * of wolfOTA-Core, and serves psa_call() requests from the non-secure
 * process over a Unix socket instead of the veneers. The non-secure side
 * uses wolfBoot's own PSA client (zephyr/src/arm_tee_*_api.c) unchanged; only
 * psa_call() itself is carried differently (sim_psa_call.c).
 *
 *   o4d-secure <device dir> [--export-deviceid FILE] [--install-staged]
 *
 * --install-staged schedules the image staged in the update partition for
 * installation and exits: an update that arrives without a pre-issued
 * certificate (test of the fallback, design 10.7 method B).
 *
 * <device dir> holds internal_flash.dd (what wolfBoot measures), rot/uds.bin
 * (the device-unique secret) and .store (wolfPSA's persistent keys and the
 * Protected Storage objects).
 */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_port.h>

#include "target.h"
#include "image.h"
#include "hal.h"
#include "wolfboot/wolfboot.h"
#include "wolfboot/arm_tee_api.h"

#include <psa/crypto.h>

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "sec_internal.h"
#include "o4d_sec.h"
#include "sim_psa_ipc.h"

/* ---- HAL hooks used by wolfBoot dice.c ------------------------------- */

#ifndef WOLFBOOT_DICE_HW
/* sim UDS: a 32-byte device-unique secret written at "factory" time.
 * MCXN947: the UDS stays inside ELS (WOLFBOOT_DICE_HW, hal_dice_* hooks). */
int hal_uds_derive_key(uint8_t* out, size_t out_len)
{
    FILE* f = fopen("rot/uds.bin", "rb");
    size_t n;

    if (f == NULL)
        return -1;
    n = fread(out, 1, out_len, f);
    fclose(f);
    return n == out_len ? 0 : -1;
}

/* not provisioned: dice.c derives the UEID from the UDS */
int hal_attestation_get_ueid(uint8_t* buf, size_t* len)
{
    (void)buf; (void)len;
    return -1;
}
#endif

/* not provisioned: dice.c uses the wolfBoot measurement */
int hal_attestation_get_implementation_id(uint8_t* buf, size_t* len)
{
    (void)buf; (void)len;
    return -1;
}

/* PSA lifecycle "secured" (0x3000): the sim device is in the field */
int hal_attestation_get_lifecycle(uint32_t* lifecycle)
{
    *lifecycle = 0x3000;
    return 0;
}

/* entropy for wolfCrypt's DRBG (CUSTOM_RAND_GENERATE_SEED in wolfBoot's
 * user_settings.h); on MCXN947 the ELS TRNG */
int hal_trng_get_entropy(unsigned char* out, unsigned len)
{
    return getrandom(out, len, 0) == (ssize_t)len ? 0 : -1;
}

/* ---- image access for dice.c (wolfBoot's image.c is not linked) ------- */

int wolfBoot_open_image(struct wolfBoot_image* img, uint8_t part)
{
    uint8_t* hdr;
    uint32_t magic, size;

    if (img == NULL || (part != PART_BOOT && part != PART_UPDATE))
        return -1;
    hdr = (uint8_t*)(part == PART_BOOT ? WOLFBOOT_PARTITION_BOOT_ADDRESS :
                                         WOLFBOOT_PARTITION_UPDATE_ADDRESS);
    memcpy(&magic, hdr, 4);
    memcpy(&size, hdr + 4, 4);
    if (magic != WOLFBOOT_MAGIC ||
        size > WOLFBOOT_PARTITION_SIZE - IMAGE_HEADER_SIZE)
        return -1;
    memset(img, 0, sizeof(*img));
    img->part = part;
    img->hdr = hdr;
    img->fw_base = hdr + IMAGE_HEADER_SIZE;
    img->fw_size = size;
    img->hdr_ok = 1;
    return 0;
}

uint16_t wolfBoot_get_header(struct wolfBoot_image* img, uint16_t type,
                             uint8_t** ptr)
{
    if (img == NULL || img->hdr == NULL)
        return 0;
    return wolfBoot_find_header(img->hdr + IMAGE_HEADER_OFFSET, type, ptr);
}

/* ---- the gateway: one psa_call per request ---------------------------- */

static int read_all(int fd, void* buf, size_t len)
{
    uint8_t* p = buf;
    while (len > 0) {
        ssize_t n = read(fd, p, len);
        if (n <= 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int write_all(int fd, const void* buf, size_t len)
{
    const uint8_t* p = buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n <= 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

/* Secure-side copies of the vectors: the request arrives by value, as the
 * veneer path copies the descriptors before using them. */
static uint8_t g_in[SIM_PSA_MAX_DATA], g_out[SIM_PSA_MAX_DATA];

static int serve_one(int fd)
{
    struct sim_psa_req req;
    struct sim_psa_rsp rsp;
    psa_invec in_vec[SIM_PSA_MAX_IOV];
    psa_outvec out_vec[SIM_PSA_MAX_IOV];
    size_t i, in_total = 0, out_total = 0, off;

    if (read_all(fd, &req, sizeof(req)) != 0)
        return -1;
    if (req.magic != SIM_PSA_MAGIC || req.in_len > SIM_PSA_MAX_IOV ||
        req.out_len > SIM_PSA_MAX_IOV)
        return -1;
    for (i = 0; i < req.in_len; i++)
        in_total += req.in_sz[i];
    for (i = 0; i < req.out_len; i++)
        out_total += req.out_sz[i];
    if (in_total > sizeof(g_in) || out_total > sizeof(g_out))
        return -1;
    if (read_all(fd, g_in, in_total) != 0)
        return -1;

    for (i = 0, off = 0; i < req.in_len; i++) {
        in_vec[i].base = req.in_sz[i] ? g_in + off : NULL;
        in_vec[i].len = req.in_sz[i];
        off += req.in_sz[i];
    }
    memset(g_out, 0, out_total);
    for (i = 0, off = 0; i < req.out_len; i++) {
        out_vec[i].base = req.out_sz[i] ? g_out + off : NULL;
        out_vec[i].len = req.out_sz[i];
        off += req.out_sz[i];
    }

    /* wolfBoot's PSA dispatch; the o4d_sec handle reaches sec_service_call()
     * through it (WOLFBOOT_PSA_EXTRA_SERVICE, patch 0003), as on hardware */
    memset(&rsp, 0, sizeof(rsp));
    rsp.status = arm_tee_psa_call((psa_handle_t)req.handle, req.type,
                                  in_vec, req.in_len, out_vec, req.out_len);

    /* outputs travel back at their declared size, with the produced length */
    for (i = 0; i < req.out_len; i++)
        rsp.out_sz[i] = (uint32_t)(out_vec[i].len <= req.out_sz[i] ?
                                   out_vec[i].len : req.out_sz[i]);
    if (write_all(fd, &rsp, sizeof(rsp)) != 0 ||
        write_all(fd, g_out, out_total) != 0)
        return -1;
    return 0;
}

static int export_file(const char* path, const uint8_t* der, size_t len)
{
    FILE* f = fopen(path, "wb");
    int ok;

    if (f == NULL)
        return -1;
    ok = fwrite(der, 1, len, f) == len;
    return (fclose(f) == 0 && ok) ? 0 : -1;
}

int main(int argc, char** argv)
{
    const char* export_path = NULL;
    struct sockaddr_un sa;
    int ls, fd, i, install = 0;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <device dir> [--export-deviceid FILE]\n", argv[0]);
        return 2;
    }
    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--export-deviceid") == 0 && i + 1 < argc)
            export_path = argv[++i];
        else if (strcmp(argv[i], "--install-staged") == 0)
            install = 1;
    }
    if (chdir(argv[1]) != 0) {
        perror(argv[1]);
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);

    /* flash as wolfBoot sees it (sim HAL maps ./internal_flash.dd) */
    hal_init();
    if (wolfCrypt_Init() != 0 || psa_crypto_init() != PSA_SUCCESS) {
        fprintf(stderr, "[secure] crypto init failed\n");
        return 1;
    }
    if (install) {
        sec_rot_fwu_install();
        printf("[secure] staged image scheduled for installation\n");
        return 0;
    }
    /* the DICE layer 0 runs at the first request, as on hardware: wolfBoot
     * (started after this process) may install an update first */

    if (export_path != NULL) {
        const uint8_t* der;
        size_t len;
        if (sec_dice_get_cert(O4D_CERT_DEVICEID, &der, &len) != 0 ||
            export_file(export_path, der, len) != 0) {
            fprintf(stderr, "[secure] cannot export the DeviceID certificate\n");
            return 1;
        }
        printf("[secure] factory: DeviceID certificate exported to %s\n", export_path);
        return 0;
    }

    ls = socket(AF_UNIX, SOCK_STREAM, 0);
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", SIM_PSA_SOCKET);
    unlink(SIM_PSA_SOCKET);
    if (ls < 0 || bind(ls, (struct sockaddr*)&sa, sizeof(sa)) != 0 ||
        listen(ls, 1) != 0) {
        perror("[secure] socket");
        return 1;
    }
    printf("[secure] PSA services ready (crypto, attestation, o4d_sec) on %s/%s\n",
           argv[1], SIM_PSA_SOCKET);

    /* one non-secure client at a time: the application of this boot */
    for (;;) {
        fd = accept(ls, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR)
                continue;
            perror("[secure] accept");
            return 1;
        }
        while (serve_one(fd) == 0)
            ;
        close(fd);
    }
}
