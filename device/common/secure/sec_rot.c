/* wolfOTA-Core secure side: the measurements as wolfBoot takes them for the
 * PSA attestation token (src/dice/dice.c), for the TcbInfo of the DICE
 * certificates. The two must agree: the verifier compares them.
 */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/sha512.h>

#include "target.h"
#include "image.h"
#include "hal.h"
#include "wolfboot/wolfboot.h"

#include <string.h>

#include "sec_internal.h"

/* wolfBoot measurement: hash of the bootloader region of flash
 * [ARCH_FLASH_OFFSET, BOOT partition), block by block as dice.c does.
 * Where the region starts at address 0 (MCXN947) wolfCrypt rejects the first
 * block (NULL data pointer, the return value is ignored), so the first
 * WOLFBOOT_SHA_BLOCK_SIZE bytes are not measured - a wolfBoot v2.10.0 issue
 * reproduced here on purpose. */
int sec_rot_bootloader_measurement(uint8_t out[SEC_MEAS_LEN])
{
    wc_Sha384 h;
    uintptr_t start = (uintptr_t)ARCH_FLASH_OFFSET;
    uint32_t size = (uint32_t)(WOLFBOOT_PARTITION_BOOT_ADDRESS - ARCH_FLASH_OFFSET);
    uint32_t pos = 0, chunk;

    if (wc_InitSha384(&h) != 0)
        return -1;
    while (pos < size) {
        chunk = WOLFBOOT_SHA_BLOCK_SIZE;
        if (pos + chunk > size)
            chunk = size - pos;
        (void)wc_Sha384Update(&h, (const uint8_t*)(start + pos), chunk);
        pos += chunk;
    }
    return wc_Sha384Final(&h, out) == 0 ? 0 : -1;
}

/* boot image measurement: the authenticated HDR_HASH of the BOOT image */
int sec_rot_image_measurement(uint8_t out[SEC_MEAS_LEN])
{
    struct wolfBoot_image img;
    uint8_t* p = NULL;

    if (wolfBoot_open_image(&img, PART_BOOT) != 0)
        return -1;
    if (wolfBoot_get_header(&img, HDR_HASH, &p) != SEC_MEAS_LEN || p == NULL)
        return -2;
    memcpy(out, p, SEC_MEAS_LEN);
    return 0;
}

/* version of the BOOT image (HDR_VERSION) */
uint32_t sec_rot_image_version(void)
{
    struct wolfBoot_image img;
    uint8_t* p = NULL;
    uint32_t v = 0;

    if (wolfBoot_open_image(&img, PART_BOOT) == 0 &&
        wolfBoot_get_header(&img, HDR_VERSION, &p) == 4 && p != NULL)
        memcpy(&v, p, 4);
    return v;
}

/* the image staged in the UPDATE partition: its authenticated-header hash
 * (what wolfBoot will measure once it boots it) and version. Its signature
 * is checked by wolfBoot before it boots; the device key derived from this
 * hash only exists if it does (design 10.7). */
int sec_rot_staged_image(uint8_t meas[SEC_MEAS_LEN], uint32_t* version)
{
    struct wolfBoot_image img;
    uint8_t* p = NULL;

    if (wolfBoot_open_image(&img, PART_UPDATE) != 0)
        return -1;
    if (wolfBoot_get_header(&img, HDR_HASH, &p) != SEC_MEAS_LEN || p == NULL)
        return -2;
    memcpy(meas, p, SEC_MEAS_LEN);
    p = NULL;
    if (wolfBoot_get_header(&img, HDR_VERSION, &p) != 4 || p == NULL)
        return -2;
    memcpy(version, p, 4);
    return 0;
}

/* update state: trial = the BOOT image runs for the first time after an
 * update (IMG_STATE_TESTING: wolfBoot rolls back at the next reset unless it
 * is confirmed); scheduled = the UPDATE image is to be installed */
void sec_rot_fwu_state(uint8_t* trial, uint8_t* scheduled)
{
    uint8_t st = 0;

    *trial = wolfBoot_get_partition_state(PART_BOOT, &st) == 0 &&
             st == IMG_STATE_TESTING;
    *scheduled = wolfBoot_get_partition_state(PART_UPDATE, &st) == 0 &&
                 st == IMG_STATE_UPDATING;
}

int sec_rot_fwu_install(void)
{
    wolfBoot_update_trigger();
    return 0;
}

int sec_rot_fwu_accept(void)
{
    wolfBoot_success();
    return 0;
}
