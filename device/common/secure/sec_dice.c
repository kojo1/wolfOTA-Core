/* wolfOTA-Core secure side: DICE layer 0 - DeviceID and the certificate chain.
 *
 *  DeviceID key  = f(UDS, wolfBoot measurement): stable across updates of the
 *                  non-secure side; it is the device identity.
 *  DeviceID cert   self-signed CA, TCG DICE TcbInfo layer 0 (wolfBoot).
 *  IAK cert        issued by DeviceID for the current IAK of wolfBoot's PSA
 *                  attestation service; TcbInfo layer 1 = image measurement,
 *                  version and SVN.
 * The IAK itself never leaves wolfBoot's attestation service (dice.c); only
 * its public key is certified here. wolfBoot does not issue these
 * certificates (yet): this is the part wolfOTA-Core adds to the secure world.
 */
#include "sec_internal.h"
#include "o4d_sec.h"

#ifdef WOLFSSL_USER_SETTINGS
#include <wolfssl/wolfcrypt/settings.h>
#else
#include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/wc_port.h>
#ifdef O4D_DICE_HW
#include <wolfssl/wolfcrypt/cryptocb.h>
#endif
#include "wolfboot/dice.h"


#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef O4D_SECURE_SERVICES
#include "printf.h"                 /* wolfBoot's UART console */
#undef  printf
#define printf wolfBoot_printf
#define fprintf(f, ...) wolfBoot_printf(__VA_ARGS__)
#endif

#define OID_TCG_DICE_TCBINFO "2.23.133.5.4.1"

static ecc_key  g_deviceid;
static int      g_ready;
static char     g_device_id[32];   /* for the log: "dev-" + 12 hex */
static uint8_t* g_devid_cert;
static size_t   g_devid_cert_len;
static uint8_t* g_iak_cert;
static size_t   g_iak_cert_len;

#ifdef O4D_DICE_HW
/* DeviceID key in the RoT hardware (ELS on MCXN947): derived there from the
 * layer-0 CDI and never exported. wolfCrypt keeps the public key and routes
 * the certificate signatures to the hardware through CryptoCb. */
#define O4D_DEVID_RoT 0x524F5430   /* "RoT0" */

static int rot_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    uint8_t rs[64];
    size_t n = sizeof(rs);
    (void)devId; (void)ctx;

    if (info->algo_type != WC_ALGO_TYPE_PK ||
        info->pk.type != WC_PK_TYPE_ECDSA_SIGN)
        return CRYPTOCB_UNAVAILABLE;
    if (hal_dice_deviceid_sign_hash(info->pk.eccsign.in, info->pk.eccsign.inlen,
                                    rs, &n) != 0 || n != sizeof(rs))
        return WC_HW_E;
    return wc_ecc_rs_raw_to_sig(rs, 32, rs + 32, 32, info->pk.eccsign.out,
                                info->pk.eccsign.outlen);
}
#endif

static void hex(char* out, const uint8_t* in, size_t len)
{
    static const char h[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        out[2 * i] = h[in[i] >> 4];
        out[2 * i + 1] = h[in[i] & 0xF];
    }
    out[2 * len] = '\0';
}

/* Deterministic P-256 key from a CDI */
static int derive_key(const uint8_t cdi[32], const char* label, ecc_key* key)
{
    uint8_t priv[32];
    uint8_t info[64];
    int ctr, rc = -1;

    for (ctr = 0; ctr < 8 && rc != 0; ctr++) {
        size_t n = strlen(label);
        memcpy(info, label, n);
        info[n] = (uint8_t)ctr;
        if (wc_HKDF_Expand(WC_SHA256, cdi, 32, info, (word32)n + 1, priv,
                           sizeof(priv)) != 0)
            break;
        wc_ecc_free(key);
        wc_ecc_init(key);
        rc = wc_ecc_import_private_key_ex(priv, sizeof(priv), NULL, 0, key,
                                          ECC_SECP256R1);
        if (rc == 0)
            rc = wc_ecc_make_pub(key, NULL);
    }
    memset(priv, 0, sizeof(priv));
    return rc;
}

/* ---- TCG DICE TcbInfo (DER) ---------------------------------------------
 * DiceTcbInfo ::= SEQUENCE {
 *   vendor [0] IMPLICIT UTF8String OPTIONAL, model [1] ..., version [2] ...,
 *   svn [3] IMPLICIT INTEGER OPTIONAL, layer [4] IMPLICIT INTEGER OPTIONAL,
 *   index [5] ..., fwids [6] IMPLICIT FWIDLIST OPTIONAL, ... }
 * FWID ::= SEQUENCE { hashAlg OBJECT IDENTIFIER, digest OCTET STRING } */

static size_t der_hdr(uint8_t* o, uint8_t tag, size_t len)
{
    o[0] = tag;
    if (len < 0x80) { o[1] = (uint8_t)len; return 2; }
    o[1] = 0x81; o[2] = (uint8_t)len; return 3;   /* < 256 is enough here */
}

static size_t der_str(uint8_t* o, uint8_t tag, const char* s)
{
    size_t n = strlen(s), h = der_hdr(o, tag, n);
    memcpy(o + h, s, n);
    return h + n;
}

/* minimal, non-negative INTEGER content */
static size_t der_uint(uint8_t* o, uint8_t tag, uint32_t v)
{
    uint8_t b[5];
    size_t n = 0, i;
    do { b[n++] = (uint8_t)v; v >>= 8; } while (v != 0);
    if (b[n - 1] & 0x80)
        b[n++] = 0x00;
    o[0] = tag;
    o[1] = (uint8_t)n;
    for (i = 0; i < n; i++)
        o[2 + i] = b[n - 1 - i];
    return n + 2;
}

static size_t tcb_info(uint8_t* out, const char* model, const char* version,
                       int svn, uint32_t layer, const uint8_t meas[SEC_MEAS_LEN])
{
    static const uint8_t oid_sha384[] = {
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
    uint8_t body[256], fwid[128];
    size_t n = 0, f = 0, h;

    n += der_str(body + n, 0x80, "wolfSSL");
    n += der_str(body + n, 0x81, model);
    if (version != NULL)
        n += der_str(body + n, 0x82, version);
    if (svn >= 0)
        n += der_uint(body + n, 0x83, (uint32_t)svn);
    n += der_uint(body + n, 0x84, layer);
    /* fwids [6] { FWID { sha384, digest } } */
    memcpy(fwid + 2, oid_sha384, sizeof(oid_sha384));
    f = 2 + sizeof(oid_sha384);
    f += der_hdr(fwid + f, 0x04, SEC_MEAS_LEN);
    memcpy(fwid + f, meas, SEC_MEAS_LEN);
    f += SEC_MEAS_LEN;
    der_hdr(fwid, 0x30, f - 2);
    h = der_hdr(body + n, 0xA6, f);
    memcpy(body + n + h, fwid, f);
    n += h + f;

    h = der_hdr(out, 0x30, n);
    memcpy(out + h, body, n);
    return h + n;
}

static void set_name(CertName* n, const char* cn, const char* o)
{
    memset(n, 0, sizeof(*n));
    snprintf(n->commonName, CTC_NAME_SIZE, "%s", cn);
    snprintf(n->org, CTC_NAME_SIZE, "%s", o);
    n->commonNameEnc = CTC_UTF8;
    n->orgEnc = CTC_UTF8;
}

/* Without a clock (NO_ASN_TIME, the secure image) the validity is fixed:
 * a DICE identity has no meaningful expiry, so notAfter is RFC 5280's
 * 99991231235959Z ("no well-defined expiration date"). */
static void set_validity(Cert* c)
{
#if defined(NO_ASN_TIME) && defined(WOLFSSL_ALT_NAMES)
    static const char nb[] = "250101000000Z";        /* UTCTime */
    static const char na[] = "99991231235959Z";      /* GeneralizedTime */
    c->beforeDate[0] = 0x17;                         /* UTCTime */
    c->beforeDate[1] = (byte)(sizeof(nb) - 1);
    memcpy(c->beforeDate + 2, nb, sizeof(nb) - 1);
    c->beforeDateSz = 2 + (int)sizeof(nb) - 1;
    c->afterDate[0] = 0x18;                          /* GeneralizedTime */
    c->afterDate[1] = (byte)(sizeof(na) - 1);
    memcpy(c->afterDate + 2, na, sizeof(na) - 1);
    c->afterDateSz = 2 + (int)sizeof(na) - 1;
#else
    (void)c;
#endif
}

static int make_cert(Cert* c, ecc_key* subject, ecc_key* issuer, WC_RNG* rng,
                     uint8_t** out, size_t* out_len)
{
    uint8_t* der = (uint8_t*)malloc(2048);
    int rc;

    if (der == NULL)
        return -1;
    rc = wc_MakeCert(c, der, 2048, NULL, subject, rng);
    if (rc > 0)
        rc = wc_SignCert(c->bodySz, c->sigType, der, 2048, NULL, issuer, rng);
    if (rc <= 0) {
        fprintf(stderr, "[dice] certificate generation failed (%d)\n", rc);
        free(der);
        return -1;
    }
    *out = der;
    *out_len = (size_t)rc;
    return 0;
}

/* obtain the current IAK public key from wolfBoot's attestation service */
static int get_iak(ecc_key* iak)
{
    uint8_t challenge[32] = { 0 }, token[1024], pub[65];
    size_t token_len = 0, pub_len = sizeof(pub);
    int rc;

    /* the IAK is derived while the token is built; read it right after */
    rc = wolfBoot_dice_get_token(challenge, sizeof(challenge), token,
                                 sizeof(token), &token_len);
    if (rc == 0)
        rc = wolfBoot_dice_get_attest_pubkey(pub, &pub_len);
    if (rc != 0 || pub_len != sizeof(pub)) {
        fprintf(stderr, "[dice] wolfBoot attestation service failed (%d)\n", rc);
        return -1;
    }
#ifdef O4D_DICE_HW
    /* from the RoT hardware: trusted, and with WOLF_CRYPTO_CB_ONLY_ECC
     * wolfCrypt has no software point validation anyway */
    return wc_ecc_import_x963_ex2(pub, (word32)pub_len, iak, ECC_SECP256R1, 0);
#else
    return wc_ecc_import_x963_ex(pub, (word32)pub_len, iak, ECC_SECP256R1);
#endif
}

/* wolfSSL's Cert is several KB: on the heap with WOLFSSL_SMALL_STACK and in
 * the secure image (wolfBoot limits the stack usage per function) */
#if defined(WOLFSSL_SMALL_STACK) || defined(O4D_SECURE_SERVICES)
#define SEC_CERT_ON_HEAP
#endif

int sec_dice_init(void)
{
    char hx[97], cn[64], ver[16];
    uint8_t boot_meas[SEC_MEAS_LEN], image_meas[SEC_MEAS_LEN];
    uint32_t fw_version = sec_rot_image_version();
    uint8_t uds[32], cdi0[32], pub[65], idhash[32], ext[256];
    word32 pub_len = sizeof(pub);
    size_t ext_len;
    ecc_key iak;
#ifdef SEC_CERT_ON_HEAP
    Cert* cert = (Cert*)XMALLOC(sizeof(Cert), NULL, DYNAMIC_TYPE_CERT);
#else
    Cert  cert_buf;
    Cert* cert = &cert_buf;
#endif
    WC_RNG rng;
    int rc = -1;

#ifdef SEC_CERT_ON_HEAP
    if (cert == NULL)
        return -1;
#endif
    /* the secure image has no TLS stack calling wolfSSL_Init(): initialize
     * wolfCrypt here (CryptoCb device table, RNG); it is reference counted */
    if (wolfCrypt_Init() != 0)
        goto out;
    wc_ecc_init(&iak);

    /* --- measurements, as wolfBoot takes them --- */
    if (sec_rot_bootloader_measurement(boot_meas) != 0 ||
        sec_rot_image_measurement(image_meas) != 0) {
        fprintf(stderr, "[dice] measurement failed (bootloader %d, image %d)\n",
                sec_rot_bootloader_measurement(boot_meas),
                sec_rot_image_measurement(image_meas));
        goto out;
    }

    /* --- layer 0: DeviceID = f(UDS, wolfBoot measurement) --- */
#ifdef O4D_DICE_HW
    /* the RoT hardware derived the DeviceID key from the layer-0 CDI */
    (void)uds; (void)derive_key;
    pub_len = sizeof(pub);
    {
        size_t n = sizeof(pub);
        if (hal_dice_get_deviceid_pubkey(pub, &n) != 0 ||
            wc_CryptoCb_RegisterDevice(O4D_DEVID_RoT, rot_cb, NULL) != 0 ||
            wc_ecc_init_ex(&g_deviceid, NULL, O4D_DEVID_RoT) != 0 ||
            wc_ecc_import_x963_ex2(pub, (word32)n, &g_deviceid,
                                   ECC_SECP256R1, 0) != 0) {
            fprintf(stderr, "[dice] DeviceID key not available from the RoT\n");
            goto out;
        }
    }
#else
    if (hal_uds_derive_key(uds, sizeof(uds)) != 0) {
        fprintf(stderr, "[dice] UDS not available\n");
        goto out;
    }
    wc_HKDF_Extract(WC_SHA256, boot_meas, SEC_MEAS_LEN, uds,
                    sizeof(uds), cdi0);
    memset(uds, 0, sizeof(uds));
    wc_ecc_init(&g_deviceid);
    if (derive_key(cdi0, "wolfOTA DeviceID", &g_deviceid) != 0) {
        fprintf(stderr, "[dice] DeviceID derivation failed\n");
        goto out;
    }
#endif

    /* device id = "dev-" + 12 hex of SHA-256(DeviceID public point) */
    wc_ecc_export_x963(&g_deviceid, pub, &pub_len);
    wc_Sha256Hash(pub, pub_len, idhash);
    hex(hx, idhash, 6);
    snprintf(g_device_id, sizeof(g_device_id), "dev-%.12s", hx);

    /* --- layer 1: IAK from the PSA attestation service (wolfBoot DICE) --- */
    if (get_iak(&iak) != 0)
        goto out;

    if (wc_InitRng(&rng) != 0)
        goto out;

    /* DeviceID certificate: self-signed CA, TcbInfo layer 0 (wolfBoot) */
    wc_InitCert(cert);
    set_name(&cert->subject, g_device_id, "wolfOTA DeviceID");
    cert->isCA = 1;
    cert->daysValid = 3650;
    set_validity(cert);
    cert->sigType = CTC_SHA256wECDSA;
    wc_SetKeyUsage(cert, "keyCertSign,digitalSignature");
    wc_SetSubjectKeyIdFromPublicKey_ex(cert, ECC_TYPE, &g_deviceid);
    ext_len = tcb_info(ext, "wolfBoot", NULL, -1, 0, boot_meas);
    wc_SetCustomExtension(cert, 0, OID_TCG_DICE_TCBINFO, ext, (word32)ext_len);
    if (make_cert(cert, &g_deviceid, &g_deviceid, &rng,
                  &g_devid_cert, &g_devid_cert_len) != 0)
        goto rng_out;

    /* IAK certificate: issued by DeviceID, TcbInfo layer 1 (o4d image) */
    wc_InitCert(cert);
    snprintf(cn, sizeof(cn), "%s IAK", g_device_id);
    set_name(&cert->subject, cn, "wolfOTA IAK");
    cert->daysValid = 3650;
    set_validity(cert);
    cert->sigType = CTC_SHA256wECDSA;
    wc_SetKeyUsage(cert, "digitalSignature");
    wc_SetIssuerBuffer(cert, g_devid_cert, (int)g_devid_cert_len);
    wc_SetAuthKeyIdFromCert(cert, g_devid_cert, (int)g_devid_cert_len);
    snprintf(ver, sizeof(ver), "%u", (unsigned)fw_version);
    ext_len = tcb_info(ext, "o4d", ver, (int)fw_version, 1, image_meas);
    wc_SetCustomExtension(cert, 0, OID_TCG_DICE_TCBINFO, ext, (word32)ext_len);
    if (make_cert(cert, &iak, &g_deviceid, &rng,
                  &g_iak_cert, &g_iak_cert_len) != 0)
        goto rng_out;
    g_ready = 1;

    hex(hx, boot_meas, 8);
    printf("[dice] layer 0: wolfBoot measurement %s... -> DeviceID %s\n",
           hx, g_device_id);
    hex(hx, image_meas, 8);
    printf("[dice] layer 1: image v%u measurement %s... -> IAK (wolfBoot PSA "
           "attestation key) certified by DeviceID\n", (unsigned)fw_version, hx);
    rc = 0;

rng_out:
    wc_FreeRng(&rng);
out:
    wc_ecc_free(&iak);
    memset(cdi0, 0, sizeof(cdi0));
#ifdef SEC_CERT_ON_HEAP
    XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
#endif
    return rc;
}

int sec_dice_get_cert(int which, const uint8_t** der, size_t* len)
{
    if (!g_ready)
        return -1;
    switch (which) {
    case O4D_CERT_DEVICEID:
        *der = g_devid_cert;
        *len = g_devid_cert_len;
        return 0;
    case O4D_CERT_IAK:
        *der = g_iak_cert;
        *len = g_iak_cert_len;
        return 0;
    default:
        return -1;
    }
}
