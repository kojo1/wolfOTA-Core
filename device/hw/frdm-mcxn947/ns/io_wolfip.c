/* wolfOTA-Core on FRDM-MCXN947: the blocking TCP client (o4d_io, used by
 * wolfCert and wolfSSL through o4d_transport.c) on wolfIP.
 *
 * wolfIP is non-blocking and moves packets only in o4d_net_poll(); each call
 * here polls the stack until its operation completes or times out. The
 * application runs one connection at a time, so nothing else needs the
 * event loop meanwhile. The network (DHCP, the host table) comes up on the
 * first connect.
 */
#include "o4d.h"
#include "o4d_net.h"

#include <stdio.h>
#include <stdlib.h>

#define NET_UP_TIMEOUT_MS 60000

static int g_up;

static int net_up(void)
{
    uint64_t until = o4d_now_ms() + NET_UP_TIMEOUT_MS;
    int rc;

    while (!g_up) {
        o4d_net_poll();
        rc = o4d_net_up();
        if (rc == O4D_NET_OK)
            g_up = 1;
        else if (o4d_now_ms() > until) {
            fprintf(stderr, "[net] network not up\n");
            return -1;
        }
        else
            o4d_net_idle();
    }
    return 0;
}

int o4d_io_connect(const char* host, int port, int timeout_ms, void** conn)
{
    O4dTcp* t;
    int rc;

    if (o4d_net_want_host(host) != 0 || net_up() != 0)
        return O4D_IO_ERR;
    t = (O4dTcp*)calloc(1, sizeof(*t));
    if (t == NULL)
        return O4D_IO_ERR;
    if (o4d_tcp_open(t, host, (uint16_t)port, timeout_ms) != O4D_NET_OK) {
        free(t);
        return O4D_IO_ERR;
    }
    while ((rc = o4d_tcp_progress(t)) == O4D_NET_AGAIN) {
        o4d_net_poll();
        o4d_net_idle();
    }
    if (rc != O4D_NET_OK) {
        fprintf(stderr, "[net] cannot connect to %s:%d\n", host, port);
        o4d_tcp_close(t);
        free(t);
        return O4D_IO_ERR;
    }
    *conn = t;
    return 0;
}

static int map(int rc)
{
    return rc == O4D_NET_CLOSED ? O4D_IO_CLOSED : O4D_IO_ERR;
}

int o4d_io_read(void* conn, uint8_t* buf, size_t len, int timeout_ms)
{
    uint64_t until = o4d_now_ms() + (uint64_t)timeout_ms;
    int rc;

    for (;;) {
        o4d_net_poll();
        rc = o4d_tcp_recv((O4dTcp*)conn, buf, len);
        if (rc > 0)
            return rc;
        if (rc != O4D_NET_AGAIN)
            return map(rc);
        if (o4d_now_ms() > until)
            return O4D_IO_TIMEOUT;
        o4d_net_idle();
    }
}

int o4d_io_write(void* conn, const uint8_t* buf, size_t len, int timeout_ms)
{
    uint64_t until = o4d_now_ms() + (uint64_t)timeout_ms;
    int rc;

    for (;;) {
        rc = o4d_tcp_send((O4dTcp*)conn, buf, len);
        o4d_net_poll();
        if (rc > 0)
            return rc;
        if (rc != O4D_NET_AGAIN)
            return map(rc);
        if (o4d_now_ms() > until)
            return O4D_IO_TIMEOUT;
        o4d_net_idle();
    }
}

void o4d_io_close(void* conn)
{
    O4dTcp* t = (O4dTcp*)conn;
    uint64_t until;

    if (t == NULL)
        return;
    o4d_tcp_close(t);
    /* let the FIN go out before the socket slot is reused */
    until = o4d_now_ms() + 50;
    while (o4d_now_ms() < until) {
        o4d_net_poll();
        o4d_net_idle();
    }
    free(t);
}
