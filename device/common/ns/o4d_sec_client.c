/* wolfOTA-Core: client of the o4d_sec service (o4d_sec.h) over PSA IPC */
#include "o4d_sec.h"

#include <psa/client.h>
#include <psa/error.h>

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
