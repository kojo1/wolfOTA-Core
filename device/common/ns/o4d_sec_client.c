/* wolfOTA-Core: client of the o4d_sec service (o4d_sec.h) over PSA IPC */
#include "o4d_sec.h"

#include <psa/client.h>
#include <psa/error.h>

#include <string.h>

int o4d_sec_get_dice_cert(int which, uint8_t* buf, size_t max, size_t* len)
{
    uint32_t w = (uint32_t)which;
    psa_invec in_vec[] = { { &w, sizeof(w) } };
    psa_outvec out_vec[] = { { buf, max } };
    psa_status_t st;

    st = psa_call(O4D_SEC_HANDLE, O4D_SEC_GET_DICE_CERT, in_vec, 1, out_vec, 1);
    *len = out_vec[0].len;
    if (st == PSA_ERROR_BUFFER_TOO_SMALL)
        return -2;
    return st == PSA_SUCCESS ? 0 : -1;
}

int o4d_sec_dev_pubkey(int which, uint8_t pub[65])
{
    uint32_t w = (uint32_t)which;
    psa_invec in_vec[] = { { &w, sizeof(w) } };
    psa_outvec out_vec[] = { { pub, 65 } };

    return psa_call(O4D_SEC_HANDLE, O4D_SEC_DEV_PUBKEY, in_vec, 1, out_vec, 1) ==
           PSA_SUCCESS && out_vec[0].len == 65 ? 0 : -1;
}

static int sign_call(int32_t type, const uint8_t* in, size_t in_len, uint8_t rs[64])
{
    psa_invec in_vec[] = { { in, in_len } };
    psa_outvec out_vec[] = { { rs, 64 } };

    return psa_call(O4D_SEC_HANDLE, type, in_vec, 1, out_vec, 1) == PSA_SUCCESS &&
           out_vec[0].len == 64 ? 0 : -1;
}

int o4d_sec_dev_sign_hash(const uint8_t* hash, size_t hash_len, uint8_t rs[64])
{
    return sign_call(O4D_SEC_DEV_SIGN_HASH, hash, hash_len, rs);
}

int o4d_sec_next_sign_csr(const uint8_t* cri, size_t cri_len, uint8_t rs[64])
{
    return sign_call(O4D_SEC_NEXT_SIGN_CSR, cri, cri_len, rs);
}

int o4d_sec_fwu_info(o4d_fwu_info* info)
{
    psa_outvec out_vec[] = { { info, sizeof(*info) } };

    memset(info, 0, sizeof(*info));
    return psa_call(O4D_SEC_HANDLE, O4D_SEC_FWU_INFO, NULL, 0, out_vec, 1) ==
           PSA_SUCCESS && out_vec[0].len == sizeof(*info) ? 0 : -1;
}

static int simple_call(int32_t type)
{
    return psa_call(O4D_SEC_HANDLE, type, NULL, 0, NULL, 0) == PSA_SUCCESS ? 0 : -1;
}

int o4d_sec_next_prepare(void) { return simple_call(O4D_SEC_NEXT_PREPARE); }
int o4d_sec_fwu_install(void)  { return simple_call(O4D_SEC_FWU_INSTALL); }
int o4d_sec_fwu_accept(void)   { return simple_call(O4D_SEC_FWU_ACCEPT); }
