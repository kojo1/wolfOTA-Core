/* wolfOTA-Core device application (non-secure side): enrollment.
 *
 *   key       device TLS key in the secure side's PSA Crypto (o4d_key.c)
 *   nonce     EST /getnonce (draft-ietf-lamps-attestation-freshness)
 *   evidence  PSA attestation token + DICE certificates (o4d_sec.h)
 *   CSR       PKCS#10 with the AttestationBundle (draft-ietf-lamps-csr-
 *             attestation), signed by the PSA key (o4d_csr.c)
 *   EST       /simpleenroll with wolfCert, the certificate stored as a file
 */
#ifndef O4D_H
#define O4D_H

#include <stddef.h>
#include <stdint.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/ecc.h>

/* ---- configuration (the sim's wolfBoot passes no arguments) ---- */
#ifndef O4D_EST_HOST
#define O4D_EST_HOST   "est.wolfota.test"
#endif
#ifndef O4D_EST_PORT
#define O4D_EST_PORT   8443
#endif
#ifndef O4D_TRUST_FILE
#define O4D_TRUST_FILE "/opt/o4d/trust/ca.crt"   /* EST server's CA (PEM) */
#endif
#ifndef O4D_CERT_FILE
#define O4D_CERT_FILE  "data/device.crt"         /* issued certificate (PEM) */
#endif

#define O4D_XSTR(x) #x
#define O4D_STR(x)  O4D_XSTR(x)

/* persistent PSA key id of the device TLS key (user range) */
#define O4D_TLS_KEY_ID   0x00004F34u
/* CryptoCb device id that routes signatures to PSA Crypto */
#define O4D_PSA_DEVID    0x50534131              /* "PSA1" */

#define O4D_NONCE_LEN    32
#define O4D_CHALLENGE_LEN 64                     /* nonce || SHA-256(SPKI) */

/* ---- o4d_key.c: the device TLS key in PSA Crypto ---- */
int  o4d_key_register(void);                     /* CryptoCb for O4D_PSA_DEVID */
int  o4d_key_create(void);                       /* new persistent key */
int  o4d_key_exists(void);
/* wolfCrypt view of the key: public point, private operations in PSA */
int  o4d_key_load(ecc_key* key);
int  o4d_key_spki(ecc_key* key, uint8_t* der, size_t max, size_t* len);

/* ---- o4d_nonce.c: EST /getnonce over TLS ---- */
int  o4d_get_nonce(const uint8_t* trust, size_t trust_len,
                   uint8_t nonce[O4D_NONCE_LEN]);

/* ---- o4d_csr.c: AttestationBundle and the CSR ---- */
int  o4d_attestation_bundle(const uint8_t* token, size_t token_len,
                            const uint8_t* iak_cert, size_t iak_len,
                            const uint8_t* devid_cert, size_t devid_len,
                            uint8_t* out, size_t max, size_t* len);
int  o4d_csr_build(ecc_key* key, const char* cn, const uint8_t* bundle,
                   size_t bundle_len, uint8_t* out, size_t max, size_t* len);

/* ---- o4d_util.c ---- */
int  o4d_device_id(const uint8_t* devid_cert, size_t len, char* out, size_t sz);
int  o4d_read_file(const char* path, uint8_t** data, size_t* len);
int  o4d_write_file(const char* path, const uint8_t* data, size_t len, int mode);
void o4d_hex(char* out, const uint8_t* in, size_t len);

#endif
