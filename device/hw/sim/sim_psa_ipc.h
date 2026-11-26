/* wolfOTA-Core sim: psa_call() between the non-secure and the secure
 * process (the sim's stand-in for wolfBoot's NSC veneer). One request
 * carries the handle, the call type and the input vectors by value; the
 * response carries the status and the output vectors. */
#ifndef SIM_PSA_IPC_H
#define SIM_PSA_IPC_H

#include <stdint.h>

#define SIM_PSA_MAGIC    0x50443453u     /* "S4DP" */
#define SIM_PSA_SOCKET   "secure.sock"   /* in the device directory */
#define SIM_PSA_MAX_IOV  4
#define SIM_PSA_MAX_DATA (16 * 1024)

struct sim_psa_req {
    uint32_t magic;
    int32_t  handle;
    int32_t  type;
    uint32_t in_len, out_len;
    uint32_t in_sz[SIM_PSA_MAX_IOV];
    uint32_t out_sz[SIM_PSA_MAX_IOV];
    /* followed by the input data */
};

struct sim_psa_rsp {
    int32_t  status;
    uint32_t out_sz[SIM_PSA_MAX_IOV];   /* produced length of each output */
    /* followed by the output buffers at their requested size */
};

#endif
