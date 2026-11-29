/* wolfOTA-Core: the platform's blocking TCP client (o4d_io_*) as wolfCert's
 * transport (EST) and as wolfSSL's I/O callbacks (EST /getnonce).
 *
 * sim: plain sockets (device/hw/sim/ns/sim_platform.c)
 * FRDM-MCXN947: wolfIP on the ENET, polled (device/hw/frdm-mcxn947/ns)
 */
#include "o4d.h"

#include <wolfcert/wolfcert.h>
#include <wolfssl/ssl.h>

#include <string.h>

#define O4D_IO_TIMEOUT_MS 15000

/* ---- wolfCert ---- */

static int wc_connect(void* ctx, const char* host, int port, int timeout_ms,
                      void** conn)
{
    (void)ctx;
    return o4d_io_connect(host, port, timeout_ms > 0 ? timeout_ms : O4D_IO_TIMEOUT_MS,
                          conn) == 0 ? WOLFCERT_OK : WOLFCERT_ERR_IO;
}

static int wc_map(int rc)
{
    if (rc > 0)
        return rc;
    if (rc == O4D_IO_CLOSED)
        return WOLFCERT_ERR_CONN_CLOSED;
    return WOLFCERT_ERR_IO;          /* timeouts too: wolfCert has no code */
}

static int wc_read(void* ctx, void* conn, uint8_t* buf, size_t len, int timeout_ms)
{
    (void)ctx;
    return wc_map(o4d_io_read(conn, buf, len,
                              timeout_ms > 0 ? timeout_ms : O4D_IO_TIMEOUT_MS));
}

static int wc_write(void* ctx, void* conn, const uint8_t* buf, size_t len,
                    int timeout_ms)
{
    (void)ctx;
    return wc_map(o4d_io_write(conn, buf, len,
                               timeout_ms > 0 ? timeout_ms : O4D_IO_TIMEOUT_MS));
}

static int wc_disconnect(void* ctx, void* conn)
{
    (void)ctx;
    o4d_io_close(conn);
    return WOLFCERT_OK;
}

void o4d_transport_wolfcert(WolfCertTransport* t)
{
    memset(t, 0, sizeof(*t));
    t->connect = wc_connect;
    t->read = wc_read;
    t->write = wc_write;
    t->disconnect = wc_disconnect;
}

/* ---- wolfSSL ---- */

static int ssl_recv(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    int rc = o4d_io_read(ctx, (uint8_t*)buf, (size_t)sz, O4D_IO_TIMEOUT_MS);
    (void)ssl;
    if (rc > 0)
        return rc;
    if (rc == O4D_IO_CLOSED)
        return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    if (rc == O4D_IO_TIMEOUT)
        return WOLFSSL_CBIO_ERR_TIMEOUT;
    return WOLFSSL_CBIO_ERR_GENERAL;
}

static int ssl_send(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    int rc = o4d_io_write(ctx, (const uint8_t*)buf, (size_t)sz, O4D_IO_TIMEOUT_MS);
    (void)ssl;
    if (rc > 0)
        return rc;
    if (rc == O4D_IO_CLOSED)
        return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    if (rc == O4D_IO_TIMEOUT)
        return WOLFSSL_CBIO_ERR_TIMEOUT;
    return WOLFSSL_CBIO_ERR_GENERAL;
}

void o4d_transport_wolfssl(WOLFSSL* ssl, void* conn)
{
    wolfSSL_SSLSetIORecv(ssl, ssl_recv);
    wolfSSL_SSLSetIOSend(ssl, ssl_send);
    wolfSSL_SetIOReadCtx(ssl, conn);
    wolfSSL_SetIOWriteCtx(ssl, conn);
}
