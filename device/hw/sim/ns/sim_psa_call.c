/* wolfOTA-Core sim: psa_call() of the non-secure side.
 *
 * On hardware this is wolfBoot's zephyr/src/wolfboot_psa_ns_api.c: psa_call()
 * enters the secure world through the arm_tee_psa_call veneer. In the sim the
 * secure world is the o4d-secure process; the same call travels over its Unix
 * socket (sim_psa_ipc.h). wolfBoot's PSA client (arm_tee_crypto_api.c,
 * arm_tee_attest_api.c) is linked unchanged on top of it. */
#include <psa/client.h>
#include <psa/error.h>

#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "sim_psa_ipc.h"

static int g_fd = -1;

static int io(int wr, void* buf, size_t len)
{
    uint8_t* p = buf;
    while (len > 0) {
        ssize_t n = wr ? write(g_fd, p, len) : read(g_fd, p, len);
        if (n <= 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int gateway(void)
{
    struct sockaddr_un sa;

    if (g_fd >= 0)
        return 0;
    g_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", SIM_PSA_SOCKET);
    if (g_fd < 0 || connect(g_fd, (struct sockaddr*)&sa, sizeof(sa)) != 0) {
        perror("[o4d] secure world (" SIM_PSA_SOCKET ")");
        if (g_fd >= 0)
            close(g_fd);
        g_fd = -1;
        return -1;
    }
    return 0;
}

psa_status_t psa_call(psa_handle_t handle, int32_t type,
                      const psa_invec* in_vec, size_t in_len,
                      psa_outvec* out_vec, size_t out_len)
{
    struct sim_psa_req req;
    struct sim_psa_rsp rsp;
    uint8_t scratch[256];
    size_t i, total = 0;

    if (in_len > SIM_PSA_MAX_IOV || out_len > SIM_PSA_MAX_IOV)
        return PSA_ERROR_PROGRAMMER_ERROR;
    if (gateway() != 0)
        return PSA_ERROR_COMMUNICATION_FAILURE;
    memset(&req, 0, sizeof(req));
    req.magic = SIM_PSA_MAGIC;
    req.handle = handle;
    req.type = type;
    req.in_len = (uint32_t)in_len;
    req.out_len = (uint32_t)out_len;
    for (i = 0; i < in_len; i++)
        req.in_sz[i] = (uint32_t)in_vec[i].len;
    for (i = 0; i < out_len; i++)
        total += req.out_sz[i] = (uint32_t)out_vec[i].len;
    if (total > SIM_PSA_MAX_DATA)
        return PSA_ERROR_PROGRAMMER_ERROR;
    if (io(1, &req, sizeof(req)) != 0)
        goto fail;
    for (i = 0; i < in_len; i++)
        if (in_vec[i].len && io(1, (void*)in_vec[i].base, in_vec[i].len) != 0)
            goto fail;
    if (io(0, &rsp, sizeof(rsp)) != 0)
        goto fail;
    /* each output comes back at its requested size */
    for (i = 0; i < out_len; i++) {
        size_t left = out_vec[i].len;
        if (out_vec[i].base != NULL) {
            if (left && io(0, out_vec[i].base, left) != 0)
                goto fail;
        }
        else {
            while (left > 0) {
                size_t n = left < sizeof(scratch) ? left : sizeof(scratch);
                if (io(0, scratch, n) != 0)
                    goto fail;
                left -= n;
            }
        }
        out_vec[i].len = rsp.out_sz[i];
    }
    return rsp.status;
fail:
    close(g_fd);
    g_fd = -1;
    return PSA_ERROR_COMMUNICATION_FAILURE;
}

/* the sim's services are connection-less (fixed handles, as wolfBoot's) */
uint32_t psa_framework_version(void) { return 0x0101; }
uint32_t psa_version(uint32_t sid) { (void)sid; return 1; }
psa_handle_t psa_connect(uint32_t sid, uint32_t version)
{
    (void)sid; (void)version;
    return PSA_ERROR_CONNECTION_REFUSED;
}
void psa_close(psa_handle_t handle) { (void)handle; }
