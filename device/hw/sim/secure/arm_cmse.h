/* wolfOTA-Core sim: <arm_cmse.h> for the secure process.
 *
 * wolfBoot's arm_tee_psa_call() checks that every descriptor and buffer the
 * non-secure caller passes lies in non-secure memory. In the sim the
 * secure process copies the request into its own buffers first
 * (sim_secure_main.c), so every pointer it hands on is its own copy and the
 * check passes. */
#ifndef SIM_ARM_CMSE_H
#define SIM_ARM_CMSE_H

#include <stddef.h>

#define CMSE_NONSECURE 0
#define cmse_check_address_range(p, s, flags) ((void)(s), (void)(flags), (void*)(p))

#endif
