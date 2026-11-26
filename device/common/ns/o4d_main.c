/* wolfOTA-Core device application: enrollment with attestation evidence.
 *
 *  1. enrolled already? the stored certificate matches the PSA key -> done
 *  2. DICE certificates (DeviceID, IAK) from the secure side
 *  3. new device TLS key in PSA Crypto (persistent, not exportable)
 *  4. nonce from the EST server (/getnonce)
 *  5. PSA attestation token, challenge = nonce || SHA-256(SPKI)
 *  6. CSR with the AttestationBundle, signed by the PSA key
 *  7. EST /simpleenroll (wolfCert); the certificate is stored
 */
#include "o4d.h"
#include "o4d_sec.h"

#include <psa/initial_attestation.h>

#include <wolfcert/wolfcert.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/sha256.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static uint8_t g_devid[2048], g_iak[2048], g_token[1024];
static uint8_t g_bundle[6144], g_csr[8192];

/* the stored certificate is for the key in PSA Crypto */
static int enrolled(void)
{
    uint8_t *pem = NULL, der[2048], spki[160], kspki[160];
    size_t pem_len = 0, kspki_len = 0;
    word32 spki_len = sizeof(spki);
    DecodedCert dc;
    ecc_key key;
    int der_len, ok = 0;

    if (o4d_read_file(O4D_CERT_FILE, &pem, &pem_len) != 0)
        return 0;
    der_len = wc_CertPemToDer(pem, (int)pem_len, der, sizeof(der), CERT_TYPE);
    free(pem);
    if (der_len <= 0 || !o4d_key_exists() || o4d_key_load(&key) != 0)
        return 0;
    wc_InitDecodedCert(&dc, der, (word32)der_len, NULL);
    if (wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL) == 0 &&
        wc_GetPubKeyDerFromCert(&dc, spki, &spki_len) == 0 &&
        o4d_key_spki(&key, kspki, sizeof(kspki), &kspki_len) == 0 &&
        kspki_len == spki_len && memcmp(spki, kspki, spki_len) == 0) {
        printf("[o4d] enrolled: %s (%s) for the device key in PSA Crypto "
               "(key id 0x%x)\n", O4D_CERT_FILE, dc.subjectCN, O4D_TLS_KEY_ID);
        ok = 1;
    }
    wc_FreeDecodedCert(&dc);
    wc_ecc_free(&key);
    return ok;
}

static int enroll(const uint8_t* trust, size_t trust_len)
{
    size_t devid_len, iak_len, token_len, bundle_len, csr_len, spki_len;
    uint8_t nonce[O4D_NONCE_LEN], challenge[O4D_CHALLENGE_LEN], spki[160];
    char device_id[32], hx[2 * O4D_NONCE_LEN + 1];
    WolfCertServerCfg srv;
    WolfCertEstResult res;
    ecc_key key;
    psa_status_t st;
    int rc;

    /* DICE certificate chain from the secure side */
    if (o4d_sec_get_dice_cert(O4D_CERT_DEVICEID, g_devid, sizeof(g_devid),
                              &devid_len) != 0 ||
        o4d_sec_get_dice_cert(O4D_CERT_IAK, g_iak, sizeof(g_iak), &iak_len) != 0 ||
        o4d_device_id(g_devid, devid_len, device_id, sizeof(device_id)) != 0) {
        fprintf(stderr, "[o4d] DICE certificates not available\n");
        return -1;
    }
    printf("[o4d] DICE: DeviceID %s (certificate %zu bytes), IAK certificate "
           "%zu bytes\n", device_id, devid_len, iak_len);

    /* device TLS key in PSA Crypto */
    if (o4d_key_create() != 0 || o4d_key_load(&key) != 0 ||
        o4d_key_spki(&key, spki, sizeof(spki), &spki_len) != 0)
        return -1;
    printf("[o4d] device key: P-256 in PSA Crypto (persistent, not exportable, "
           "key id 0x%x)\n", O4D_TLS_KEY_ID);

    /* freshness: nonce from the EST server */
    if (o4d_get_nonce(trust, trust_len, nonce) != 0)
        goto fail;
    o4d_hex(hx, nonce, 8);
    printf("[o4d] EST /getnonce: nonce %s...\n", hx);

    /* evidence: token over nonce || SHA-256(SPKI) */
    memcpy(challenge, nonce, O4D_NONCE_LEN);
    wc_Sha256Hash(spki, (word32)spki_len, challenge + O4D_NONCE_LEN);
    st = psa_initial_attest_get_token(challenge, sizeof(challenge), g_token,
                                      sizeof(g_token), &token_len);
    if (st != PSA_SUCCESS) {
        fprintf(stderr, "[o4d] psa_initial_attest_get_token failed (%d)\n", (int)st);
        goto fail;
    }
    if (o4d_attestation_bundle(g_token, token_len, g_iak, iak_len, g_devid,
                               devid_len, g_bundle, sizeof(g_bundle),
                               &bundle_len) != 0 ||
        o4d_csr_build(&key, device_id, g_bundle, bundle_len, g_csr,
                      sizeof(g_csr), &csr_len) != 0)
        goto fail;
    printf("[o4d] CSR CN=%s with AttestationBundle (token %zu + certificates "
           "%zu bytes): %zu bytes, signed in PSA Crypto\n", device_id, token_len,
           iak_len + devid_len, csr_len);

    /* EST /simpleenroll */
    memset(&srv, 0, sizeof(srv));
    srv.protocol = WOLFCERT_PROTO_EST;
    srv.server_url = "https://" O4D_EST_HOST ":" O4D_STR(O4D_EST_PORT) "/.well-known/est";
    srv.trust_anchors = trust;
    srv.trust_anchors_len = trust_len;
    srv.verify_server = 1;
    memset(&res, 0, sizeof(res));
    rc = wolfcert_est_simple_enroll(&srv, g_csr, csr_len, &res);
    if (rc != WOLFCERT_OK || res.status != WOLFCERT_EST_STATUS_SUCCESS) {
        fprintf(stderr, "[o4d] EST /simpleenroll rejected: %s (status %d)\n",
                wolfcert_strerror(rc), (int)res.status);
        wolfcert_est_result_free(&res);
        goto fail;
    }
    mkdir("data", 0700);
    rc = o4d_write_file(O4D_CERT_FILE, res.cert_pem.data, res.cert_pem.len, 0644);
    wolfcert_est_result_free(&res);
    wc_ecc_free(&key);
    if (rc != 0)
        return -1;
    printf("[o4d] EST /simpleenroll: device certificate issued, stored in %s\n",
           O4D_CERT_FILE);
    return 0;
fail:
    wc_ecc_free(&key);
    return -1;
}

int main(void)
{
    uint8_t* trust = NULL;
    size_t trust_len = 0;
    int rc;

    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("[o4d] wolfOTA-Core device application (non-secure)\n");
    if (wolfcert_init(NULL) != WOLFCERT_OK || o4d_key_register() != 0) {
        fprintf(stderr, "[o4d] init failed\n");
        return 1;
    }
    if (enrolled()) {
        wolfcert_cleanup();
        return 0;
    }
    if (o4d_read_file(O4D_TRUST_FILE, &trust, &trust_len) != 0) {
        fprintf(stderr, "[o4d] trust anchor %s missing\n", O4D_TRUST_FILE);
        return 1;
    }
    rc = enroll(trust, trust_len);
    free(trust);
    wolfcert_cleanup();
    if (rc != 0) {
        fprintf(stderr, "[o4d] enrollment failed\n");
        return 1;
    }
    return 0;
}
