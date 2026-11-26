/* wolfOTA-Core: the device TLS key, kept by the secure side's PSA Crypto.
 *
 * The key is a persistent, non-exportable P-256 key (O4D_TLS_KEY_ID).
 * wolfCrypt sees an ecc_key with the public point and the CryptoCb device
 * O4D_PSA_DEVID; its signatures (the CSR here, TLS CertificateVerify later)
 * are made by psa_sign_hash() on the secure side. */
#include "o4d.h"

#include <psa/crypto.h>

#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#include <stdio.h>
#include <string.h>

static int psa_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    uint8_t rs[64];
    size_t n = 0;
    psa_algorithm_t alg;
    psa_status_t st;
    (void)devId; (void)ctx;

    if (info->algo_type != WC_ALGO_TYPE_PK ||
        info->pk.type != WC_PK_TYPE_ECDSA_SIGN)
        return CRYPTOCB_UNAVAILABLE;
    switch (info->pk.eccsign.inlen) {
    case 32: alg = PSA_ALG_ECDSA(PSA_ALG_SHA_256); break;
    case 48: alg = PSA_ALG_ECDSA(PSA_ALG_SHA_384); break;
    default: return BAD_FUNC_ARG;
    }
    st = psa_sign_hash(O4D_TLS_KEY_ID, alg, info->pk.eccsign.in,
                       info->pk.eccsign.inlen, rs, sizeof(rs), &n);
    if (st != PSA_SUCCESS || n != sizeof(rs)) {
        fprintf(stderr, "[o4d] psa_sign_hash failed (%d)\n", (int)st);
        return WC_HW_E;
    }
    return wc_ecc_rs_raw_to_sig(rs, 32, rs + 32, 32, info->pk.eccsign.out,
                                info->pk.eccsign.outlen);
}

int o4d_key_register(void)
{
    if (psa_crypto_init() != PSA_SUCCESS)
        return -1;
    return wc_CryptoCb_RegisterDevice(O4D_PSA_DEVID, psa_cb, NULL) == 0 ? 0 : -1;
}

int o4d_key_exists(void)
{
    uint8_t pub[65];
    size_t n = 0;
    return psa_export_public_key(O4D_TLS_KEY_ID, pub, sizeof(pub), &n) ==
           PSA_SUCCESS && n == sizeof(pub);
}

int o4d_key_create(void)
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id = 0;
    psa_status_t st;

    (void)psa_destroy_key(O4D_TLS_KEY_ID);   /* re-enrollment: a fresh key */
    psa_set_key_id(&a, O4D_TLS_KEY_ID);
    psa_set_key_lifetime(&a, PSA_KEY_LIFETIME_PERSISTENT);
    psa_set_key_type(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&a, 256);
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&a, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));
    st = psa_generate_key(&a, &id);
    if (st != PSA_SUCCESS || id != O4D_TLS_KEY_ID) {
        fprintf(stderr, "[o4d] psa_generate_key failed (%d)\n", (int)st);
        return -1;
    }
    return 0;
}

int o4d_key_load(ecc_key* key)
{
    uint8_t pub[65];
    size_t n = 0;

    if (psa_export_public_key(O4D_TLS_KEY_ID, pub, sizeof(pub), &n) !=
        PSA_SUCCESS || n != sizeof(pub))
        return -1;
    if (wc_ecc_init_ex(key, NULL, O4D_PSA_DEVID) != 0)
        return -1;
    return wc_ecc_import_x963_ex(pub, (word32)n, key, ECC_SECP256R1) == 0 ? 0 : -1;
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
