/* wolfOTA-Core device application: enrollment with attestation evidence, and
 * certificate updates synchronized with firmware updates (design 10.7).
 *
 * Device key Dev_F1: derived by the secure side from the running image, so
 * a new image has a new key. At every power-on:
 *
 *  1. certificate for this boot's Dev_F1? the current one in Protected
 *     Storage, or the one pre-issued for this image before its installation
 *  2. none: enroll - nonce (/getnonce), PSA attestation token over
 *     nonce || SHA-256(SPKI), CSR with the AttestationBundle, /simpleenroll
 *     (the initial enrollment, and the fallback after an update that came
 *     without a pre-issued certificate)
 *  3. first boot of an update (trial): confirm it only with a certificate;
 *     without one wolfBoot rolls back at the next reset, where the previous
 *     image derives its key - and its certificate works - again
 *  4. an update staged in the update partition: pre-issuance - the secure
 *     side derives the next key Dev_F1' from the staged image, the token of
 *     the running image binds it, /simplereenroll authenticated with the
 *     current certificate returns its certificate, then the installation is
 *     scheduled
 */
#include "o4d.h"
#include "o4d_sec.h"

#include <psa/initial_attestation.h>

#include <wolfcert/wolfcert.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/sha256.h>

#include <stdio.h>
#include <string.h>

static uint8_t g_devid[1024], g_iak[1024], g_devnext[1024], g_token[1024];
static uint8_t g_cert[1024], g_next[1024];
static uint8_t g_bundle[4096], g_csr[4096];
static char g_device_id[32];

/* the certificate in Protected Storage `uid` is for the device key `which`;
 * *len its size; the key fingerprint (8 hex of SHA-256(SPKI)) in fp */
static int cert_for_key(uint32_t uid, int which, uint8_t* der, size_t max,
                        size_t* len, char cn[64], char fp[17])
{
    uint8_t spki[160], kspki[160], h[32];
    size_t kspki_len = 0;
    word32 spki_len = sizeof(spki);
    DecodedCert dc;
    ecc_key key;
    int ok = 0;

    if (o4d_cert_load(uid, der, max, len) != 0)
        return 0;
    if (o4d_key_load(which, &key) != 0)
        return 0;
    wc_InitDecodedCert(&dc, der, (word32)*len, NULL);
    if (wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL) == 0 &&
        wc_GetPubKeyDerFromCert(&dc, spki, &spki_len) == 0 &&
        o4d_key_spki(&key, kspki, sizeof(kspki), &kspki_len) == 0 &&
        kspki_len == spki_len && memcmp(spki, kspki, spki_len) == 0) {
        snprintf(cn, 64, "%s", dc.subjectCN);
        wc_Sha256Hash(spki, spki_len, h);
        o4d_hex(fp, h, 8);
        ok = 1;
    }
    wc_FreeDecodedCert(&dc);
    wc_ecc_free(&key);
    return ok;
}

#ifdef O4D_PRINT_DEVICEID
/* the DeviceID certificate on the console, for the manufacturer's
 * registration (hardware: there is no other channel out of the device) */
static void print_deviceid(const uint8_t* der, size_t len)
{
    static uint8_t pem[2048];
    int n = wc_DerToPem(der, (word32)len, pem, sizeof(pem), CERT_TYPE);

    if (n <= 0)
        return;
    printf("[o4d] DeviceID certificate (registration):\n%.*s", n, (char*)pem);
}
#endif

static void est_server(WolfCertServerCfg* srv, const uint8_t* trust, size_t trust_len)
{
    memset(srv, 0, sizeof(*srv));
    o4d_transport_wolfcert(&srv->transport);
    srv->protocol = WOLFCERT_PROTO_EST;
    srv->server_url = "https://" O4D_EST_HOST ":" O4D_STR(O4D_EST_PORT) "/.well-known/est";
    srv->trust_anchors = trust;
    srv->trust_anchors_len = trust_len;
    srv->verify_server = 1;
}

/* CSR for the device key `which` with fresh attestation evidence: the token
 * of the running image binds the key; for the next key the bundle also
 * carries its certificate from the DeviceID (the staged image) */
static int evidence_csr(int which, const uint8_t* trust, size_t trust_len,
                        size_t* csr_len)
{
    size_t devid_len, iak_len, next_len = 0, token_len, bundle_len, spki_len;
    uint8_t nonce[O4D_NONCE_LEN], challenge[O4D_CHALLENGE_LEN], spki[160];
    const uint8_t* certs[3];
    size_t lens[3];
    char hx[2 * O4D_NONCE_LEN + 1];
    ecc_key key;
    psa_status_t st;
    int n = 0, rc = -1;

    if (o4d_sec_get_dice_cert(O4D_CERT_DEVICEID, g_devid, sizeof(g_devid),
                              &devid_len) != 0 ||
        o4d_sec_get_dice_cert(O4D_CERT_IAK, g_iak, sizeof(g_iak), &iak_len) != 0 ||
        (which == O4D_DEV_NEXT &&
         o4d_sec_get_dice_cert(O4D_CERT_DEV_NEXT, g_devnext, sizeof(g_devnext),
                               &next_len) != 0)) {
        fprintf(stderr, "[o4d] DICE certificates not available\n");
        return -1;
    }
    if (o4d_key_load(which, &key) != 0 ||
        o4d_key_spki(&key, spki, sizeof(spki), &spki_len) != 0) {
        fprintf(stderr, "[o4d] device key not available\n");
        return -1;
    }

    /* freshness: nonce from the EST server */
    if (o4d_get_nonce(trust, trust_len, nonce) != 0)
        goto out;
    o4d_hex(hx, nonce, 8);
    printf("[o4d] EST /getnonce: nonce %s...\n", hx);

    /* evidence: token over nonce || SHA-256(SPKI) */
    memcpy(challenge, nonce, O4D_NONCE_LEN);
    wc_Sha256Hash(spki, (word32)spki_len, challenge + O4D_NONCE_LEN);
    st = psa_initial_attest_get_token(challenge, sizeof(challenge), g_token,
                                      sizeof(g_token), &token_len);
    if (st != PSA_SUCCESS) {
        fprintf(stderr, "[o4d] psa_initial_attest_get_token failed (%d)\n", (int)st);
        goto out;
    }
    if (which == O4D_DEV_NEXT) {
        certs[n] = g_devnext;
        lens[n++] = next_len;
    }
    certs[n] = g_iak;
    lens[n++] = iak_len;
    certs[n] = g_devid;
    lens[n++] = devid_len;
    if (o4d_attestation_bundle(g_token, token_len, certs, lens, n, g_bundle,
                               sizeof(g_bundle), &bundle_len) != 0 ||
        o4d_csr_build(&key, g_device_id, g_bundle, bundle_len, g_csr,
                      sizeof(g_csr), csr_len) != 0)
        goto out;
    printf("[o4d] CSR CN=%s for %s with AttestationBundle (token %zu bytes, %d "
           "certificates): %zu bytes, signed in the secure side\n", g_device_id,
           which == O4D_DEV_NEXT ? "the next key Dev_F1'" : "Dev_F1", token_len,
           n, *csr_len);
    rc = 0;
out:
    wc_ecc_free(&key);
    return rc;
}

/* the issued certificate (PEM) into Protected Storage */
static int keep_cert(uint32_t uid, WolfCertEstResult* res, uint8_t* der, size_t max)
{
    int n = wc_CertPemToDer(res->cert_pem.data, (int)res->cert_pem.len, der,
                            (int)max, CERT_TYPE);
    return n > 0 && o4d_cert_save(uid, der, (size_t)n) == 0 ? n : -1;
}

static int enroll(const uint8_t* trust, size_t trust_len)
{
    WolfCertServerCfg srv;
    WolfCertEstResult res;
    size_t csr_len;
    int rc, n;

    if (evidence_csr(O4D_DEV_CURRENT, trust, trust_len, &csr_len) != 0)
        return -1;
    est_server(&srv, trust, trust_len);
    memset(&res, 0, sizeof(res));
    rc = wolfcert_est_simple_enroll(&srv, g_csr, csr_len, &res);
    if (rc != WOLFCERT_OK || res.status != WOLFCERT_EST_STATUS_SUCCESS) {
        fprintf(stderr, "[o4d] EST /simpleenroll rejected: %s (status %d)\n",
                wolfcert_strerror(rc), (int)res.status);
        wolfcert_est_result_free(&res);
        return -1;
    }
    n = keep_cert(O4D_PS_UID_CERT, &res, g_cert, sizeof(g_cert));
    wolfcert_est_result_free(&res);
    if (n < 0) {
        fprintf(stderr, "[o4d] cannot store the device certificate\n");
        return -1;
    }
    printf("[o4d] EST /simpleenroll: device certificate issued (%d bytes), "
           "stored in PSA Protected Storage\n", n);
    return 0;
}

/* pre-issuance for the staged update: the certificate of Dev_F1' while the
 * current certificate (cert, cert_len) and Dev_F1 still work */
static int pre_issue(const uint8_t* trust, size_t trust_len,
                     const uint8_t* cert, size_t cert_len, uint32_t version)
{
    WolfCertKeyCfg kc;
    WolfCertKey* tls_key = NULL;
    WolfCertServerCfg srv;
    WolfCertEstResult res;
    size_t csr_len;
    int rc, n;

    if (o4d_sec_next_prepare() != 0) {
        fprintf(stderr, "[o4d] next device key not available\n");
        return -1;
    }
    printf("[o4d] staged update v%u: next device key Dev_F1' derived by the "
           "secure side\n", (unsigned)version);
    if (evidence_csr(O4D_DEV_NEXT, trust, trust_len, &csr_len) != 0)
        return -1;

    /* TLS client identity: the current certificate, Dev_F1 in the secure side */
    memset(&kc, 0, sizeof(kc));
    kc.type = WOLFCERT_KEY_ECC;
    kc.param = 256;
    kc.dev_id = O4D_DEV_DEVID;
    kc.key_id = (const uint8_t*)O4D_DEV_KEY_ID;
    kc.key_id_len = sizeof(O4D_DEV_KEY_ID) - 1;
    rc = wolfcert_key_from_id(&kc, cert, cert_len, &tls_key);
    if (rc != WOLFCERT_OK) {
        fprintf(stderr, "[o4d] TLS client key: %s\n", wolfcert_strerror(rc));
        return -1;
    }
    est_server(&srv, trust, trust_len);
    memset(&res, 0, sizeof(res));
    rc = wolfcert_est_simple_reenroll(&srv, cert, cert_len, tls_key, g_csr,
                                      csr_len, &res);
    wolfcert_key_free(tls_key);
    if (rc != WOLFCERT_OK || res.status != WOLFCERT_EST_STATUS_SUCCESS) {
        fprintf(stderr, "[o4d] EST /simplereenroll rejected: %s (status %d)\n",
                wolfcert_strerror(rc), (int)res.status);
        wolfcert_est_result_free(&res);
        return -1;
    }
    n = keep_cert(O4D_PS_UID_CERT_NEXT, &res, g_next, sizeof(g_next));
    wolfcert_est_result_free(&res);
    if (n < 0) {
        fprintf(stderr, "[o4d] cannot store the pre-issued certificate\n");
        return -1;
    }
    printf("[o4d] EST /simplereenroll (mutual TLS with the current certificate): "
           "certificate for Dev_F1' pre-issued (%d bytes), kept until v%u runs\n",
           n, (unsigned)version);
    return 0;
}

int o4d_run(void)
{
    const uint8_t* trust = NULL;
    size_t trust_len = 0, devid_len = 0, len = 0, next_len = 0;
    o4d_fwu_info fi;
    char cn[64], fp[17];
    int have, promote = 0;

    printf("[o4d] wolfOTA-Core device application (non-secure)\n");
    if (wolfcert_init(NULL) != WOLFCERT_OK || o4d_key_register() != 0 ||
        o4d_sec_fwu_info(&fi) != 0 ||
        o4d_sec_get_dice_cert(O4D_CERT_DEVICEID, g_devid, sizeof(g_devid),
                              &devid_len) != 0 ||
        o4d_device_id(g_devid, devid_len, g_device_id, sizeof(g_device_id)) != 0) {
        fprintf(stderr, "[o4d] init failed\n");
        return 1;
    }
    printf("[o4d] DeviceID %s, image v%u%s\n", g_device_id, (unsigned)fi.version,
           fi.trial ? " (first boot after an update, not confirmed)" : "");
#ifdef O4D_PRINT_DEVICEID
    print_deviceid(g_devid, devid_len);
#endif
    if (o4d_platform_trust(&trust, &trust_len) != 0) {
        fprintf(stderr, "[o4d] no trust anchor for the EST server\n");
        return 1;
    }

    /* 1. a certificate for this boot's Dev_F1 */
    have = cert_for_key(O4D_PS_UID_CERT, O4D_DEV_CURRENT, g_cert, sizeof(g_cert),
                        &len, cn, fp);
    if (have) {
        printf("[o4d] enrolled: device certificate %s (%zu bytes, PSA Protected "
               "Storage) for Dev_F1 %s... of this image\n", cn, len, fp);
    }
    else if (cert_for_key(O4D_PS_UID_CERT_NEXT, O4D_DEV_CURRENT, g_next,
                          sizeof(g_next), &next_len, cn, fp)) {
        printf("[o4d] enrolled: pre-issued device certificate %s for Dev_F1 "
               "%s... of this image (no EST request)\n", cn, fp);
        have = promote = 1;
    }
    else {
        /* 2. initial enrollment, or the fallback after an update */
        if (fi.trial)
            printf("[o4d] no certificate for the key of this image: "
                   "re-enrollment after the update (fallback)\n");
        have = enroll(trust, trust_len) == 0;
        if (have)
            have = cert_for_key(O4D_PS_UID_CERT, O4D_DEV_CURRENT, g_cert,
                                sizeof(g_cert), &len, cn, fp);
        if (have)
            printf("[o4d] device certificate %s for Dev_F1 %s...\n", cn, fp);
    }

    /* 3. trial: confirm only with a certificate */
    if (fi.trial) {
        if (!have) {
            printf("[o4d] update to v%u NOT confirmed: wolfBoot rolls back at "
                   "the next reset\n", (unsigned)fi.version);
            wolfcert_cleanup();
            return 1;
        }
        if (o4d_sec_fwu_accept() != 0) {
            fprintf(stderr, "[o4d] cannot confirm the update\n");
            wolfcert_cleanup();
            return 1;
        }
        printf("[o4d] update to v%u confirmed\n", (unsigned)fi.version);
    }
    /* the previous certificate stays until the update is confirmed: a
     * rollback finds it valid for the previous image's key again */
    if (promote) {
        if (o4d_cert_save(O4D_PS_UID_CERT, g_next, next_len) != 0) {
            fprintf(stderr, "[o4d] cannot store the device certificate\n");
            wolfcert_cleanup();
            return 1;
        }
        memcpy(g_cert, g_next, next_len);
        len = next_len;
        o4d_cert_remove(O4D_PS_UID_CERT_NEXT);
        printf("[o4d] pre-issued certificate is now the device certificate\n");
    }
    if (!have) {
        fprintf(stderr, "[o4d] enrollment failed\n");
        wolfcert_cleanup();
        return 1;
    }

    /* 4. a staged update: pre-issuance, then schedule the installation */
    if (fi.staged && !fi.scheduled) {
        if (pre_issue(trust, trust_len, g_cert, len, fi.staged_version) == 0 &&
            o4d_sec_fwu_install() == 0)
            printf("[o4d] update to v%u scheduled: installed at the next reset\n",
                   (unsigned)fi.staged_version);
        else
            printf("[o4d] update to v%u not scheduled: no certificate for its "
                   "key\n", (unsigned)fi.staged_version);
    }
    wolfcert_cleanup();
    return 0;
}
