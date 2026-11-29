/* wolfOTA-Core: the one secure-side service beyond the PSA Certified APIs.
 *
 * The non-secure application reaches the secure side only through
 *   - PSA Initial Attestation  (psa/initial_attestation.h)
 *   - PSA Crypto               (psa/crypto.h; entropy)
 *   - PSA Protected Storage    (the device certificates)
 *   - this header              (DICE certificates, the device key, update)
 * all carried by PSA IPC (psa_call) to wolfBoot's secure services.
 *
 * Device key Dev_F1 = KDF(CDI_F1, "wolfOTA Dev"), CDI_F1 = KDF(CDI_F0,
 * H(F1)): derived by the secure side at every boot, never stored, never
 * exported; it changes with the image (design 10.4). For an update staged in
 * the update partition the secure side derives the next key Dev_F1' the same
 * way, so its certificate can be obtained while the current key still works
 * (pre-issuance, design 10.7).
 */
#ifndef O4D_SEC_H
#define O4D_SEC_H

#include <stddef.h>
#include <stdint.h>

#define O4D_CERT_DEVICEID 0   /* layer 0: f(UDS, wolfBoot), stable across image updates */
#define O4D_CERT_IAK      1   /* layer 1: wolfBoot's IAK, reissued at boot when the image changes */
#define O4D_CERT_DEV_NEXT 2   /* Dev_F1' of the staged image, issued by the DeviceID
                               * (after o4d_sec_next_prepare) */

/* DER certificate built by the secure side. 0 on success, *len = size;
 * -1 on error, -2 if max is too small (*len = size needed). */
int o4d_sec_get_dice_cert(int which, uint8_t* buf, size_t max, size_t* len);

/* ---- device key ---- */
#define O4D_DEV_CURRENT 0     /* Dev_F1 of the running image */
#define O4D_DEV_NEXT    1     /* Dev_F1' of the staged image */

/* public key, X9.63 uncompressed (65 bytes). 0 on success. */
int o4d_sec_dev_pubkey(int which, uint8_t pub[65]);
/* ECDSA with the current Dev_F1 over a SHA-256/384 hash: raw r||s */
int o4d_sec_dev_sign_hash(const uint8_t* hash, size_t hash_len, uint8_t rs[64]);
/* ECDSA with Dev_F1' over SHA-256 of a PKCS#10 CertificationRequestInfo
 * whose public key is Dev_F1' - the only signature the next key makes */
int o4d_sec_next_sign_csr(const uint8_t* cri, size_t cri_len, uint8_t rs[64]);

/* ---- firmware update (a stand-in for PSA Firmware Update: wolfBoot's
 * update trigger and confirmation, run by the secure side) ---- */
typedef struct {
    uint32_t version;         /* running image */
    uint8_t  trial;           /* 1: first boot of an update, not confirmed */
    uint8_t  staged;          /* 1: a newer image is in the update partition */
    uint8_t  scheduled;       /* 1: its installation is scheduled */
    uint8_t  pad;
    uint32_t staged_version;
} o4d_fwu_info;

int o4d_sec_fwu_info(o4d_fwu_info* info);
/* derive Dev_F1' for the staged image and issue its certificate */
int o4d_sec_next_prepare(void);
/* schedule the installation of the staged image at the next reset */
int o4d_sec_fwu_install(void);
/* confirm the running (trial) image */
int o4d_sec_fwu_accept(void);

/* ---- PSA IPC binding (shared by the client and the secure dispatcher) ----
 * A connection-less handle next to wolfBoot's (crypto 1, PS 2, attest 4). */
#define O4D_SEC_HANDLE          ((int32_t)0x40)
#define O4D_SEC_GET_DICE_CERT   2001   /* in[0]: uint32_t which; out[0]: DER */
#define O4D_SEC_DEV_PUBKEY      2002   /* in[0]: uint32_t which; out[0]: 65 B */
#define O4D_SEC_DEV_SIGN_HASH   2003   /* in[0]: hash; out[0]: r||s */
#define O4D_SEC_NEXT_SIGN_CSR   2004   /* in[0]: CRI; out[0]: r||s */
#define O4D_SEC_FWU_INFO        2005   /* out[0]: o4d_fwu_info */
#define O4D_SEC_NEXT_PREPARE    2006
#define O4D_SEC_FWU_INSTALL     2007
#define O4D_SEC_FWU_ACCEPT      2008

#endif
