/* wolfOTA-Core: helpers of the device application */
#include "o4d.h"

#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/sha256.h>

#include <psa/protected_storage.h>

#include <stdio.h>
#include <string.h>

void o4d_hex(char* out, const uint8_t* in, size_t len)
{
    static const char h[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        out[2 * i] = h[in[i] >> 4];
        out[2 * i + 1] = h[in[i] & 0xF];
    }
    out[2 * len] = '\0';
}

/* device id = "dev-" + 12 hex of SHA-256(DeviceID public point), as the
 * secure side and the verifier compute it */
int o4d_device_id(const uint8_t* devid_cert, size_t len, char* out, size_t sz)
{
    DecodedCert dc;
    ecc_key k;
    uint8_t spki[160], pt[65], h[32];
    word32 spki_len = sizeof(spki), pt_len = sizeof(pt), idx = 0;
    char hx[13];
    int rc = -1;

    wc_InitDecodedCert(&dc, devid_cert, (word32)len, NULL);
    wc_ecc_init(&k);
    if (wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL) == 0 &&
        wc_GetPubKeyDerFromCert(&dc, spki, &spki_len) == 0 &&
        wc_EccPublicKeyDecode(spki, &idx, &k, spki_len) == 0 &&
        wc_ecc_export_x963(&k, pt, &pt_len) == 0 &&
        wc_Sha256Hash(pt, pt_len, h) == 0) {
        o4d_hex(hx, h, 6);
        snprintf(out, sz, "dev-%s", hx);
        rc = 0;
    }
    wc_ecc_free(&k);
    wc_FreeDecodedCert(&dc);
    return rc;
}

/* the device certificate (DER) in PSA Protected Storage: kept by the
 * secure side across resets (wolfBoot patch 0002, the flash key vault) */
int o4d_cert_load(uint32_t uid, uint8_t* der, size_t max, size_t* len)
{
    /* psa_ps_get() returns min(object size, max) bytes */
    if (psa_ps_get(uid, 0, max, der, len) != PSA_SUCCESS ||
        *len == 0 || *len >= max)
        return -1;
    return 0;
}

int o4d_cert_save(uint32_t uid, const uint8_t* der, size_t len)
{
    return psa_ps_set(uid, len, der, 0) == PSA_SUCCESS ? 0 : -1;
}

void o4d_cert_remove(uint32_t uid)
{
    (void)psa_ps_remove(uid);
}
