/* wolfOTA-Core secure side: PSA IPC dispatch of the o4d_sec service.
 *
 * Called with descriptors already copied and checked by the PSA IPC layer
 * (wolfBoot's arm_tee_psa_call on hardware, the sim gateway in the sim). */
#include "sec_internal.h"
#include "o4d_sec.h"

#include <psa/error.h>
#include <string.h>

int32_t sec_service_call(int32_t type, const psa_invec* in_vec, size_t in_len,
                         psa_outvec* out_vec, size_t out_len)
{
    const uint8_t* der = NULL;
    size_t der_len = 0;
    uint32_t which;

    switch (type) {
    case O4D_SEC_GET_DICE_CERT:
        if (in_len != 1 || out_len != 1 || in_vec[0].len != sizeof(which))
            return PSA_ERROR_INVALID_ARGUMENT;
        memcpy(&which, in_vec[0].base, sizeof(which));
        if (sec_dice_get_cert((int)which, &der, &der_len) != 0)
            return PSA_ERROR_DOES_NOT_EXIST;
        if (out_vec[0].len < der_len) {
            out_vec[0].len = der_len;
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }
        memcpy(out_vec[0].base, der, der_len);
        out_vec[0].len = der_len;
        return PSA_SUCCESS;
    default:
        return PSA_ERROR_NOT_SUPPORTED;
    }
}
