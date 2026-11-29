/* wolfOTA-Core secure side: DICE layer 0 - DeviceID and the certificate chain.
 *
 *  DeviceID key  = f(UDS, wolfBoot measurement): stable across updates of the
 *                  non-secure side; it is the device identity.
 *  DeviceID cert   self-signed CA, TCG DICE TcbInfo layer 0 (wolfBoot).
 *  IAK cert        issued by DeviceID for the current IAK of wolfBoot's PSA
 *                  attestation service; TcbInfo layer 1 = image measurement,
 *                  version and SVN.
 *  Dev_F1          the device (TLS) key, KDF(CDI_F1, "wolfOTA Dev") with
 *                  CDI_F1 = KDF(CDI_F0, image measurement): derived at every
 *                  boot, never stored or exported, it changes with the image.
 *  Dev_F1' + cert  the same for the image staged in the UPDATE partition, and
 *                  its certificate issued by DeviceID (TcbInfo layer 1 = the
 *                  staged image): obtained before the update is installed
 *                  (pre-issuance, design 10.7).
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

/* device key: CDI_F0 stays in secure RAM to derive Dev_F1 and Dev_F1'
 * (software DICE: the UDS is readable at run time anyway) */
static uint8_t  g_cdi0[32];
static ecc_key  g_dev;                 /* Dev_F1, running image */
static int      g_dev_ready;
static ecc_key  g_next;                /* Dev_F1', staged image */
static int      g_next_ready;
static uint8_t* g_next_cert;
static size_t   g_next_cert_len;
static WC_RNG   g_rng;
static int      g_rng_ready;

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

/* Dev key of an image: KDF(KDF(CDI_F0, measurement), "wolfOTA Dev") */
static int derive_dev(const uint8_t meas[SEC_MEAS_LEN], ecc_key* key)
{
    uint8_t cdi1[32];
    int rc;

    if (wc_HKDF_Extract(WC_SHA256, meas, SEC_MEAS_LEN, g_cdi0, sizeof(g_cdi0),
                        cdi1) != 0)
        return -1;
    rc = derive_key(cdi1, "wolfOTA Dev", key);
    memset(cdi1, 0, sizeof(cdi1));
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
    /* layer 1 device key Dev_F1 = f(CDI_F0, image measurement) */
    memcpy(g_cdi0, cdi0, sizeof(g_cdi0));
    wc_ecc_init(&g_dev);
    if (derive_dev(image_meas, &g_dev) != 0) {
        fprintf(stderr, "[dice] Dev_F1 derivation failed\n");
        goto out;
    }
    g_dev_ready = 1;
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
    if (!g_rng_ready && wc_InitRng(&g_rng) == 0)
        g_rng_ready = 1;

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
           "attestation key) certified by DeviceID%s\n", (unsigned)fw_version, hx,
           g_dev_ready ? ", device key Dev_F1" : "");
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

/* on hardware the first request runs the layer 0, once (the sim does the
 * same: its secure process starts before wolfBoot installs an update) */
static int ready(void)
{
    static int tried;
    if (!g_ready && !tried) {
        tried = 1;
        (void)sec_dice_init();
    }
    return g_ready;
}

int sec_dice_get_cert(int which, const uint8_t** der, size_t* len)
{
    if (!ready())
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
    case O4D_CERT_DEV_NEXT:
        if (!g_next_ready)
            return -1;
        *der = g_next_cert;
        *len = g_next_cert_len;
        return 0;
    default:
        return -1;
    }
}

/* ---- the device key ------------------------------------------------------ */

int sec_dice_dev_pubkey(int which, uint8_t pub[65])
{
    ecc_key* k = which == O4D_DEV_NEXT ? &g_next : &g_dev;
    word32 n = 65;

    if (!ready() || !(which == O4D_DEV_NEXT ? g_next_ready : g_dev_ready))
        return -1;
    return wc_ecc_export_x963(k, pub, &n) == 0 && n == 65 ? 0 : -1;
}

static int sign_raw(ecc_key* k, const uint8_t* hash, size_t hash_len,
                    uint8_t rs[64])
{
    uint8_t der[80];
    word32 der_len = sizeof(der), rl = 32, sl = 32;
    uint8_t r[32], sv[32];

    if (!g_rng_ready ||
        wc_ecc_sign_hash(hash, (word32)hash_len, der, &der_len, &g_rng, k) != 0 ||
        wc_ecc_sig_to_rs(der, der_len, r, &rl, sv, &sl) != 0 || rl > 32 || sl > 32)
        return -1;
    memset(rs, 0, 64);
    memcpy(rs + 32 - rl, r, rl);
    memcpy(rs + 64 - sl, sv, sl);
    return 0;
}

int sec_dice_dev_sign_hash(const uint8_t* hash, size_t hash_len, uint8_t rs[64])
{
    if (!ready() || !g_dev_ready || (hash_len != 32 && hash_len != 48))
        return -1;
    return sign_raw(&g_dev, hash, hash_len, rs);
}

/* Dev_F1' for the image staged in the UPDATE partition, and its certificate
 * from the DeviceID with the staged image's TcbInfo (layer 1) */
int sec_dice_next_prepare(void)
{
    uint8_t meas[SEC_MEAS_LEN], ext[256];
    uint32_t ver = 0;
    char cn[64], vs[16], hx[17];
    size_t ext_len;
    Cert* cert;
    int rc = -1;

    if (!ready() || !g_dev_ready)
        return -1;
    if (sec_rot_staged_image(meas, &ver) != 0 || ver <= sec_rot_image_version())
        return -2;                          /* nothing newer is staged */
    g_next_ready = 0;
    free(g_next_cert);
    g_next_cert = NULL;
    wc_ecc_free(&g_next);
    wc_ecc_init(&g_next);
    if (derive_dev(meas, &g_next) != 0)
        return -1;

    cert = (Cert*)XMALLOC(sizeof(Cert), NULL, DYNAMIC_TYPE_CERT);
    if (cert == NULL)
        return -1;
    wc_InitCert(cert);
    snprintf(cn, sizeof(cn), "%s Dev v%u", g_device_id, (unsigned)ver);
    set_name(&cert->subject, cn, "wolfOTA Dev");
    cert->daysValid = 3650;
    set_validity(cert);
    cert->sigType = CTC_SHA256wECDSA;
    wc_SetKeyUsage(cert, "digitalSignature");
    wc_SetIssuerBuffer(cert, g_devid_cert, (int)g_devid_cert_len);
    wc_SetAuthKeyIdFromCert(cert, g_devid_cert, (int)g_devid_cert_len);
    snprintf(vs, sizeof(vs), "%u", (unsigned)ver);
    ext_len = tcb_info(ext, "o4d", vs, (int)ver, 1, meas);
    wc_SetCustomExtension(cert, 0, OID_TCG_DICE_TCBINFO, ext, (word32)ext_len);
    if (make_cert(cert, &g_next, &g_deviceid, &g_rng, &g_next_cert,
                  &g_next_cert_len) == 0) {
        g_next_ready = 1;
        rc = 0;
        hex(hx, meas, 8);
        printf("[dice] staged image v%u measurement %s... -> next device key "
               "Dev_F1' certified by DeviceID\n", (unsigned)ver, hx);
    }
    XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
    return rc;
}

/* DER element at p (< end): its total size, the content in *c / *clen */
static size_t der_elem(const uint8_t* p, const uint8_t* end, uint8_t tag,
                       const uint8_t** c, size_t* clen)
{
    size_t h = 2, n;

    if (end - p < 2 || p[0] != tag)
        return 0;
    n = p[1];
    if (n & 0x80) {
        size_t i, k = n & 0x7F;
        if (k == 0 || k > 2 || (size_t)(end - p) < 2 + k)
            return 0;
        for (n = 0, i = 0; i < k; i++)
            n = (n << 8) | p[2 + i];
        h += k;
    }
    if ((size_t)(end - p) < h + n)
        return 0;
    *c = p + h;
    *clen = n;
    return h + n;
}

/* The next key signs nothing but a CertificationRequestInfo for itself:
 *   SEQUENCE { INTEGER 0, Name, SubjectPublicKeyInfo = Dev_F1', [0] ... } */
int sec_dice_next_sign_csr(const uint8_t* cri, size_t cri_len, uint8_t rs[64])
{
    uint8_t spki[128], hash[32];
    const uint8_t *body, *c, *p, *end;
    size_t body_len, clen, n;
    int spki_len;

    if (!ready() || !g_next_ready)
        return -1;
    if (der_elem(cri, cri + cri_len, 0x30, &body, &body_len) != cri_len)
        return -1;
    p = body;
    end = body + body_len;
    if ((n = der_elem(p, end, 0x02, &c, &clen)) == 0 || clen != 1 || c[0] != 0)
        return -1;                                     /* version 0 */
    p += n;
    if ((n = der_elem(p, end, 0x30, &c, &clen)) == 0)  /* subject */
        return -1;
    p += n;
    if ((n = der_elem(p, end, 0x30, &c, &clen)) == 0)  /* subjectPKInfo */
        return -1;
    spki_len = wc_EccPublicKeyToDer(&g_next, spki, sizeof(spki), 1);
    if (spki_len <= 0 || (size_t)spki_len != n || memcmp(p, spki, n) != 0) {
        fprintf(stderr, "[dice] next key: not a CSR for Dev_F1', refused\n");
        return -1;
    }
    if (wc_Sha256Hash(cri, (word32)cri_len, hash) != 0)
        return -1;
    return sign_raw(&g_next, hash, sizeof(hash), rs);
}
