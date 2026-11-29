/* wolfOTA-Core: the device key, kept by the secure side.
 *
 * Dev_F1 = KDF(CDI_F1, "wolfOTA Dev") is derived by the secure side from the
 * running image at every boot; it is never stored or exported and changes
 * with the image (design 10.4). wolfCrypt sees an ecc_key with the public
 * point and a CryptoCb device id; its signatures (the CSR, TLS
 * CertificateVerify) are made on the secure side:
 *
 *   O4D_DEV_DEVID   Dev_F1 of the running image: any SHA-256/384 hash
 *   O4D_NEXT_DEVID  Dev_F1' of a staged update: its own CSR only - the
 *                   secure side checks the CertificationRequestInfo
 */
#include "o4d.h"
#include "o4d_sec.h"

#include <psa/crypto.h>

#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/sha256.h>

#include <stdio.h>
#include <string.h>

static const uint8_t* g_cri;
static size_t g_cri_len;

void o4d_key_csr_body(const uint8_t* cri, size_t len)
{
    g_cri = cri;
    g_cri_len = len;
}

static int dev_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    uint8_t rs[64], h[32];
    int rc;
    (void)ctx;

    if (info->algo_type != WC_ALGO_TYPE_PK ||
        info->pk.type != WC_PK_TYPE_ECDSA_SIGN)
        return CRYPTOCB_UNAVAILABLE;
    if (devId == O4D_DEV_DEVID) {
        if (info->pk.eccsign.inlen != 32 && info->pk.eccsign.inlen != 48)
            return BAD_FUNC_ARG;
        rc = o4d_sec_dev_sign_hash(info->pk.eccsign.in, info->pk.eccsign.inlen, rs);
    }
    else {
        /* the secure side hashes the request info itself: it must be the
         * one this hash is of */
        if (g_cri == NULL || info->pk.eccsign.inlen != sizeof(h) ||
            wc_Sha256Hash(g_cri, (word32)g_cri_len, h) != 0 ||
            memcmp(h, info->pk.eccsign.in, sizeof(h)) != 0)
            return BAD_FUNC_ARG;
        rc = o4d_sec_next_sign_csr(g_cri, g_cri_len, rs);
    }
    if (rc != 0) {
        fprintf(stderr, "[o4d] device key: secure-side signature refused\n");
        return WC_HW_E;
    }
    return wc_ecc_rs_raw_to_sig(rs, 32, rs + 32, 32, info->pk.eccsign.out,
                                info->pk.eccsign.outlen);
}

int o4d_key_register(void)
{
    if (psa_crypto_init() != PSA_SUCCESS)
        return -1;
    if (wc_CryptoCb_RegisterDevice(O4D_DEV_DEVID, dev_cb, NULL) != 0 ||
        wc_CryptoCb_RegisterDevice(O4D_NEXT_DEVID, dev_cb, NULL) != 0)
        return -1;
    return 0;
}

int o4d_key_load(int which, ecc_key* key)
{
    uint8_t pub[65];

    if (o4d_sec_dev_pubkey(which, pub) != 0)
        return -1;
    if (wc_ecc_init_ex(key, NULL, which == O4D_DEV_NEXT ? O4D_NEXT_DEVID :
                                                          O4D_DEV_DEVID) != 0)
        return -1;
    return wc_ecc_import_x963_ex(pub, sizeof(pub), key, ECC_SECP256R1) == 0 ? 0 : -1;
}

/* SubjectPublicKeyInfo DER, as it appears in the CSR */
int o4d_key_spki(ecc_key* key, uint8_t* der, size_t max, size_t* len)
{
    int n = wc_EccPublicKeyToDer(key, der, (word32)max, 1);
    if (n <= 0)
        return -1;
    *len = (size_t)n;
    return 0;
}
