/* wolfOTA-Core device application (non-secure side): enrollment.
 *
 *   key       device key Dev_F1, derived by the secure side from the image
 *             (o4d_key.c); Dev_F1' of a staged update for pre-issuance
 *   nonce     EST /getnonce (draft-ietf-lamps-attestation-freshness)
 *   evidence  PSA attestation token + DICE certificates (o4d_sec.h)
 *   CSR       PKCS#10 with the AttestationBundle (draft-ietf-lamps-csr-
 *             attestation), signed by the PSA key (o4d_csr.c)
 *   EST       /simpleenroll with wolfCert, the certificate kept in PSA
 *             Protected Storage; /simplereenroll for the next key of a staged
 *             update while the current one works (design 10.7)
 */
#ifndef O4D_H
#define O4D_H

#include <stddef.h>
#include <stdint.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/ecc.h>

/* ---- configuration ---- */
#ifndef O4D_EST_HOST
#define O4D_EST_HOST   "est.wolfota.test"
#endif
#ifndef O4D_EST_PORT
#define O4D_EST_PORT   8443
#endif

#define O4D_XSTR(x) #x
#define O4D_STR(x)  O4D_XSTR(x)

/* CryptoCb device ids that route signatures to the secure side:
 * Dev_F1 (any hash) and Dev_F1' (its own CSR only) */
#define O4D_DEV_DEVID    0x44455631              /* "DEV1" */
#define O4D_NEXT_DEVID   0x44455632              /* "DEV2" */
/* key id under which wolfSSL refers to Dev_F1 in TLS (opaque) */
#define O4D_DEV_KEY_ID   "o4d-dev-f1"

/* PSA Protected Storage uids of the device certificates (DER): the current
 * one, and the pre-issued one for the key of a staged update */
#define O4D_PS_UID_CERT      0x4F340001u
#define O4D_PS_UID_CERT_NEXT 0x4F340002u

#define O4D_NONCE_LEN    32
#define O4D_CHALLENGE_LEN 64                     /* nonce || SHA-256(SPKI) */

/* ---- o4d_key.c: the device key in the secure side ---- */
int  o4d_key_register(void);                     /* CryptoCb for both keys */
/* wolfCrypt view of Dev_F1 (O4D_DEV_CURRENT) or Dev_F1' (O4D_DEV_NEXT):
 * public point, private operations in the secure side */
int  o4d_key_load(int which, ecc_key* key);
int  o4d_key_spki(ecc_key* key, uint8_t* der, size_t max, size_t* len);
/* the CertificationRequestInfo the next key is about to sign */
void o4d_key_csr_body(const uint8_t* cri, size_t len);

/* ---- o4d_nonce.c: EST /getnonce over TLS ---- */
int  o4d_get_nonce(const uint8_t* trust, size_t trust_len,
                   uint8_t nonce[O4D_NONCE_LEN]);

/* ---- o4d_csr.c: AttestationBundle and the CSR ---- */
/* certs: the DICE certificates (IAK, DeviceID; for a pre-issuance also the
 * Dev_F1' certificate) */
int  o4d_attestation_bundle(const uint8_t* token, size_t token_len,
                            const uint8_t* const* certs, const size_t* cert_lens,
                            int ncerts, uint8_t* out, size_t max, size_t* len);
int  o4d_csr_build(ecc_key* key, const char* cn, const uint8_t* bundle,
                   size_t bundle_len, uint8_t* out, size_t max, size_t* len);

/* ---- o4d_main.c: the application, called by the platform's main() ---- */
int  o4d_run(void);

/* ---- platform (device/hw/<target>/ns) ---- */
/* the EST server's trust anchor (PEM) */
int  o4d_platform_trust(const uint8_t** pem, size_t* len);
/* blocking TCP client: bytes moved (> 0) or O4D_IO_* (< 0) */
#define O4D_IO_ERR     (-1)
#define O4D_IO_CLOSED  (-2)
#define O4D_IO_TIMEOUT (-3)
int  o4d_io_connect(const char* host, int port, int timeout_ms, void** conn);
int  o4d_io_read(void* conn, uint8_t* buf, size_t len, int timeout_ms);
int  o4d_io_write(void* conn, const uint8_t* buf, size_t len, int timeout_ms);
void o4d_io_close(void* conn);

/* ---- o4d_transport.c: o4d_io for wolfCert and wolfSSL ---- */
struct WolfCertTransport;
void o4d_transport_wolfcert(struct WolfCertTransport* t);
struct WOLFSSL;
void o4d_transport_wolfssl(struct WOLFSSL* ssl, void* conn);

/* ---- o4d_util.c ---- */
int  o4d_device_id(const uint8_t* devid_cert, size_t len, char* out, size_t sz);
/* the device certificates in PSA Protected Storage (uid O4D_PS_UID_*) */
int  o4d_cert_load(uint32_t uid, uint8_t* der, size_t max, size_t* len);
int  o4d_cert_save(uint32_t uid, const uint8_t* der, size_t len);
void o4d_cert_remove(uint32_t uid);
void o4d_hex(char* out, const uint8_t* in, size_t len);

#endif
