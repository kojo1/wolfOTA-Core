/* wolfOTA-Core secure side: internal interfaces.
 *
 * The secure side is wolfBoot's secure world (WOLFCRYPT_TZ_PSA): its DICE /
 * PSA attestation, PSA Crypto (wolfPSA) and the services added here - the
 * DICE layer 0 (DeviceID) and the certificate chain. The non-secure side
 * never includes this header.
 */
#ifndef SEC_INTERNAL_H
#define SEC_INTERNAL_H

#include <stddef.h>
#include <stdint.h>
/* the standard PSA status codes first: arm_tee_api.h defines its own
 * (different) values only where none are defined yet */
#include <psa/error.h>
#include "wolfboot/arm_tee_api.h"   /* psa_invec / psa_outvec */

/* measurements use the wolfBoot image hash (HASH=SHA384) */
#define SEC_MEAS_LEN 48

/* ---- measurements as wolfBoot takes them (sec_rot.c) ---- */
int      sec_rot_bootloader_measurement(uint8_t out[SEC_MEAS_LEN]);
int      sec_rot_image_measurement(uint8_t out[SEC_MEAS_LEN]);
uint32_t sec_rot_image_version(void);
int      sec_rot_staged_image(uint8_t meas[SEC_MEAS_LEN], uint32_t* version);
/* wolfBoot's update state and its trigger / confirmation */
void     sec_rot_fwu_state(uint8_t* trial, uint8_t* scheduled);
int      sec_rot_fwu_install(void);
int      sec_rot_fwu_accept(void);

/* ---- RoT hardware DICE (ELS on MCXN947, O4D_DICE_HW): the DeviceID key
 * (layer 0) next to wolfBoot's hal_dice_* hooks for the IAK ---- */
#ifdef O4D_DICE_HW
int hal_dice_get_deviceid_pubkey(uint8_t* buf, size_t* len);    /* X9.63, 65 B */
int hal_dice_deviceid_sign_hash(const uint8_t* hash, size_t hash_len,
                                uint8_t* sig, size_t* sig_len);  /* raw R||S */
#endif
int hal_uds_derive_key(uint8_t* out, size_t out_len);

/* ---- DICE layer 0: DeviceID and certificates (sec_dice.c) ---- */
int sec_dice_init(void);
/* which: O4D_CERT_DEVICEID / O4D_CERT_IAK / O4D_CERT_DEV_NEXT */
int sec_dice_get_cert(int which, const uint8_t** der, size_t* len);
/* the device key Dev_F1 and the next key Dev_F1' (o4d_sec.h) */
int sec_dice_dev_pubkey(int which, uint8_t pub[65]);
int sec_dice_dev_sign_hash(const uint8_t* hash, size_t hash_len, uint8_t rs[64]);
int sec_dice_next_prepare(void);
int sec_dice_next_sign_csr(const uint8_t* cri, size_t cri_len, uint8_t rs[64]);

/* ---- PSA IPC dispatch of the o4d_sec service (sec_service.c) ---- */
int32_t sec_service_call(int32_t type, const psa_invec* in_vec, size_t in_len,
                         psa_outvec* out_vec, size_t out_len);

#endif
