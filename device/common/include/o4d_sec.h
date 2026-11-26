/* wolfOTA-Core: the one secure-side service beyond the PSA Certified APIs.
 *
 * The non-secure application reaches the secure side only through
 *   - PSA Initial Attestation  (psa/initial_attestation.h)
 *   - PSA Crypto               (psa/crypto.h; the device TLS key)
 *   - this header              (the DICE certificate chain)
 * all carried by PSA IPC (psa_call) to wolfBoot's secure services.
 */
#ifndef O4D_SEC_H
#define O4D_SEC_H

#include <stddef.h>
#include <stdint.h>

#define O4D_CERT_DEVICEID 0   /* layer 0: f(UDS, wolfBoot), stable across image updates */
#define O4D_CERT_IAK      1   /* layer 1: wolfBoot's IAK, reissued at boot when the image changes */

/* DER certificate built by the secure side. 0 on success, *len = size;
 * -1 on error, -2 if max is too small (*len = size needed). */
int o4d_sec_get_dice_cert(int which, uint8_t* buf, size_t max, size_t* len);

/* ---- PSA IPC binding (shared by the client and the secure dispatcher) ----
 * A connection-less handle next to wolfBoot's (crypto 1, PS 2, attest 4). */
#define O4D_SEC_HANDLE          ((int32_t)0x40)
#define O4D_SEC_GET_DICE_CERT   2001   /* in[0]: uint32_t which; out[0]: DER */

#endif
