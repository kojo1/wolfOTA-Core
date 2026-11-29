/* wolfOTA-Core secure side: PSA IPC dispatch of the o4d_sec service.
 *
 * Called with descriptors already copied and checked by the PSA IPC layer
 * (wolfBoot's arm_tee_psa_call on hardware, the sim gateway in the sim). */
#include "sec_internal.h"
#include "o4d_sec.h"

#include <psa/error.h>
#include <string.h>

static int32_t out_bytes(psa_outvec* out, const void* p, size_t n)
{
    if (out->len < n) {
        out->len = n;
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    memcpy(out->base, p, n);
    out->len = n;
    return PSA_SUCCESS;
}

static int in_u32(const psa_invec* in_vec, size_t in_len, uint32_t* v)
{
    if (in_len != 1 || in_vec[0].len != sizeof(*v))
        return -1;
    memcpy(v, in_vec[0].base, sizeof(*v));
    return 0;
}

int32_t sec_service_call(int32_t type, const psa_invec* in_vec, size_t in_len,
                         psa_outvec* out_vec, size_t out_len)
{
    const uint8_t* der = NULL;
    size_t der_len = 0;
    uint8_t buf[65];
    uint32_t which;
    o4d_fwu_info fi;
    int rc;

    switch (type) {
    case O4D_SEC_GET_DICE_CERT:
        if (in_u32(in_vec, in_len, &which) != 0 || out_len != 1)
            return PSA_ERROR_INVALID_ARGUMENT;
        if (sec_dice_get_cert((int)which, &der, &der_len) != 0)
            return PSA_ERROR_DOES_NOT_EXIST;
        return out_bytes(&out_vec[0], der, der_len);

    case O4D_SEC_DEV_PUBKEY:
        if (in_u32(in_vec, in_len, &which) != 0 || out_len != 1)
            return PSA_ERROR_INVALID_ARGUMENT;
        if (sec_dice_dev_pubkey((int)which, buf) != 0)
            return PSA_ERROR_DOES_NOT_EXIST;
        return out_bytes(&out_vec[0], buf, 65);

    case O4D_SEC_DEV_SIGN_HASH:
    case O4D_SEC_NEXT_SIGN_CSR:
        if (in_len != 1 || out_len != 1 || out_vec[0].len < 64)
            return PSA_ERROR_INVALID_ARGUMENT;
        rc = type == O4D_SEC_DEV_SIGN_HASH ?
            sec_dice_dev_sign_hash(in_vec[0].base, in_vec[0].len, buf) :
            sec_dice_next_sign_csr(in_vec[0].base, in_vec[0].len, buf);
        if (rc != 0)
            return PSA_ERROR_NOT_PERMITTED;
        return out_bytes(&out_vec[0], buf, 64);

    case O4D_SEC_FWU_INFO: {
        uint8_t meas[SEC_MEAS_LEN];
        uint32_t ver = 0;

        if (out_len != 1)
            return PSA_ERROR_INVALID_ARGUMENT;
        memset(&fi, 0, sizeof(fi));
        fi.version = sec_rot_image_version();
        sec_rot_fwu_state(&fi.trial, &fi.scheduled);
        if (sec_rot_staged_image(meas, &ver) == 0 && ver > fi.version) {
            fi.staged = 1;
            fi.staged_version = ver;
        }
        return out_bytes(&out_vec[0], &fi, sizeof(fi));
    }
    case O4D_SEC_NEXT_PREPARE:
        rc = sec_dice_next_prepare();
        return rc == 0 ? PSA_SUCCESS :
               rc == -2 ? PSA_ERROR_DOES_NOT_EXIST : PSA_ERROR_GENERIC_ERROR;
    case O4D_SEC_FWU_INSTALL:
        return sec_rot_fwu_install() == 0 ? PSA_SUCCESS : PSA_ERROR_GENERIC_ERROR;
    case O4D_SEC_FWU_ACCEPT:
        return sec_rot_fwu_accept() == 0 ? PSA_SUCCESS : PSA_ERROR_GENERIC_ERROR;
    default:
        return PSA_ERROR_NOT_SUPPORTED;
    }
}
