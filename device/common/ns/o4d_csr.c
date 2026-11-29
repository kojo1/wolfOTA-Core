/* wolfOTA-Core: the CSR with attestation evidence.
 *
 * AttestationBundle (draft-ietf-lamps-csr-attestation):
 *
 *   AttestationBundle ::= SEQUENCE {
 *     attestations SEQUENCE SIZE (1..MAX) OF AttestationStatement,
 *     certs        SEQUENCE SIZE (1..MAX) OF LimitedCertChoices OPTIONAL }
 *   AttestationStatement ::= SEQUENCE { type OBJECT IDENTIFIER, stmt ANY }
 *
 * with one statement - the PSA attestation token (COSE_Sign1) as an OCTET
 * STRING, type O4D_OID_PSA_TOKEN - and the IAK and DeviceID certificates that
 * chain the token's key to the device identity; for the key of a staged
 * update also its certificate from the DeviceID (the staged image's TcbInfo).
 *
 * Placement (plan B): the draft carries the bundle as the PKCS#10 attribute
 * id-aa-attestation. wolfSSL's CSR generator cannot add arbitrary attributes,
 * so for now the bundle is a non-critical extension with the same OID inside
 * the extensionRequest attribute. The verifier accepts both placements.
 */
#include "o4d.h"

#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/random.h>

#include <stdio.h>
#include <string.h>

/* id-aa-attestation { id-aa 59 } = 1.2.840.113549.1.9.16.2.59 */
#define O4D_OID_ATTESTATION "1.2.840.113549.1.9.16.2.59"

/* PSA attestation token statement type: no OID is registered for it yet, so
 * a UUID-based OID (ITU-T X.667, 2.25.<uuid>) of wolfOTA-Core:
 * 2.25.37854860928605142238374153493122129871
 * (1c7a94bd-bf19-468c-bd47-9b5f39bc1fcf) */
static const uint8_t O4D_OID_PSA_TOKEN[] = {
    0x06, 0x13, 0x69, 0xb8, 0xfa, 0xca, 0xaf, 0xb7, 0xf1, 0xca, 0x9a, 0x99,
    0xbd, 0xa3, 0xe6, 0xeb, 0xf3, 0xcd, 0xf0, 0xbf, 0x4f
};

/* DER header for tag/len; returns its size (lengths < 65536) */
static size_t hdr_len(size_t len)
{
    return len < 0x80 ? 2 : (len < 0x100 ? 3 : 4);
}

static uint8_t* put_hdr(uint8_t* p, uint8_t tag, size_t len)
{
    *p++ = tag;
    if (len < 0x80) {
        *p++ = (uint8_t)len;
    }
    else if (len < 0x100) {
        *p++ = 0x81;
        *p++ = (uint8_t)len;
    }
    else {
        *p++ = 0x82;
        *p++ = (uint8_t)(len >> 8);
        *p++ = (uint8_t)len;
    }
    return p;
}

int o4d_attestation_bundle(const uint8_t* token, size_t token_len,
                           const uint8_t* const* cert, const size_t* cert_len,
                           int ncerts, uint8_t* out, size_t max, size_t* len)
{
    size_t stmt   = sizeof(O4D_OID_PSA_TOKEN) + hdr_len(token_len) + token_len;
    size_t stmts  = hdr_len(stmt) + stmt;                  /* AttestationStatement */
    size_t atts   = hdr_len(stmts) + stmts;                /* attestations */
    size_t certs  = 0, certsq, body, total;
    uint8_t* p = out;
    int i;

    for (i = 0; i < ncerts; i++)
        certs += cert_len[i];
    certsq = hdr_len(certs) + certs;                       /* certs */
    body   = atts + certsq;
    total  = hdr_len(body) + body;

    if (total > max || total >= 0x10000)
        return -1;
    p = put_hdr(p, 0x30, body);
    p = put_hdr(p, 0x30, stmts);
    p = put_hdr(p, 0x30, stmt);
    memcpy(p, O4D_OID_PSA_TOKEN, sizeof(O4D_OID_PSA_TOKEN));
    p += sizeof(O4D_OID_PSA_TOKEN);
    p = put_hdr(p, 0x04, token_len);
    memcpy(p, token, token_len);
    p += token_len;
    p = put_hdr(p, 0x30, certs);
    for (i = 0; i < ncerts; i++) {
        memcpy(p, cert[i], cert_len[i]);
        p += cert_len[i];
    }
    *len = (size_t)(p - out);
    return 0;
}

int o4d_csr_build(ecc_key* key, const char* cn, const uint8_t* bundle,
                  size_t bundle_len, uint8_t* out, size_t max, size_t* len)
{
    Cert cert;
    WC_RNG rng;
    int rc;

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.version = 0;   /* PKCS#10 v1 (RFC 2986); wc_InitCert sets X.509 v3 */
    snprintf(cert.subject.commonName, CTC_NAME_SIZE, "%s", cn);
    snprintf(cert.subject.org, CTC_NAME_SIZE, "%s", "wolfOTA-Core");
    cert.sigType = CTC_SHA256wECDSA;
    if ((rc = wc_SetCustomExtension(&cert, 0, O4D_OID_ATTESTATION, bundle,
                                    (word32)bundle_len)) != 0) {
        fprintf(stderr, "[o4d] csr: attestation extension (%d)\n", rc);
        return -1;
    }
    rc = wc_MakeCertReq_ex(&cert, out, (word32)max, ECC_TYPE, key);
    if (rc <= 0) {
        fprintf(stderr, "[o4d] csr: MakeCertReq (%d)\n", rc);
        return -1;
    }
    if (wc_InitRng(&rng) != 0)
        return -1;
    /* the signature is made by the secure side through the key's CryptoCb;
     * the next key signs only this CertificationRequestInfo */
    o4d_key_csr_body(out, (size_t)cert.bodySz);
    rc = wc_SignCert_ex(cert.bodySz, cert.sigType, out, (word32)max, ECC_TYPE,
                        key, &rng);
    wc_FreeRng(&rng);
    if (rc <= 0) {
        fprintf(stderr, "[o4d] csr: SignCert (%d)\n", rc);
        return -1;
    }
    *len = (size_t)rc;
    return 0;
}
