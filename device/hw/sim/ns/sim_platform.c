/* wolfOTA-Core sim: the platform of the device application.
 *
 *   main()        wolfBoot sim starts o4d.elf as a process
 *   trust anchor  the EST server's CA from the trust volume (a file)
 *   o4d_io        blocking TCP over the host's sockets (poll() timeouts)
 */
#include "o4d.h"

#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef O4D_TRUST_FILE
#define O4D_TRUST_FILE "/opt/o4d/trust/ca.crt"   /* EST server's CA (PEM) */
#endif

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    return o4d_run();
}

int o4d_platform_trust(const uint8_t** pem, size_t* len)
{
    static uint8_t buf[8192];
    FILE* f = fopen(O4D_TRUST_FILE, "rb");
    size_t n;

    if (f == NULL) {
        fprintf(stderr, "[o4d] trust anchor %s missing\n", O4D_TRUST_FILE);
        return -1;
    }
    n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n == 0)
        return -1;
    buf[n] = 0;
    *pem = buf;
    *len = n;
    return 0;
}

/* ---- o4d_io on sockets; conn is the descriptor + 1 (never NULL) ---- */

#define FD(conn) ((int)(intptr_t)(conn) - 1)

static int wait_fd(int fd, short ev, int timeout_ms)
{
    struct pollfd p = { fd, ev, 0 };
    int rc;

    do {
        rc = poll(&p, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    return rc > 0 ? 0 : (rc == 0 ? O4D_IO_TIMEOUT : O4D_IO_ERR);
}

int o4d_io_connect(const char* host, int port, int timeout_ms, void** conn)
{
    struct addrinfo hints, *res = NULL, *ai;
    char ps[8];
    int fd = -1;

    (void)timeout_ms;      /* connect() on the container network is quick */
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(ps, sizeof(ps), "%d", port);
    if (getaddrinfo(host, ps, &hints, &res) != 0) {
        fprintf(stderr, "[o4d] %s: name not resolved\n", host);
        return O4D_IO_ERR;
    }
    for (ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd >= 0 && connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        if (fd >= 0)
            close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        fprintf(stderr, "[o4d] cannot connect to %s:%d\n", host, port);
        return O4D_IO_ERR;
    }
    *conn = (void*)(intptr_t)(fd + 1);
    return 0;
}

int o4d_io_read(void* conn, uint8_t* buf, size_t len, int timeout_ms)
{
    ssize_t n;
    int rc = wait_fd(FD(conn), POLLIN, timeout_ms);

    if (rc != 0)
        return rc;
    n = recv(FD(conn), buf, len, 0);
    if (n > 0)
        return (int)n;
    return n == 0 ? O4D_IO_CLOSED : O4D_IO_ERR;
}

int o4d_io_write(void* conn, const uint8_t* buf, size_t len, int timeout_ms)
{
    ssize_t n;
    int rc = wait_fd(FD(conn), POLLOUT, timeout_ms);

    if (rc != 0)
        return rc;
    n = send(FD(conn), buf, len, MSG_NOSIGNAL);
    return n > 0 ? (int)n : (errno == EPIPE ? O4D_IO_CLOSED : O4D_IO_ERR);
}

void o4d_io_close(void* conn)
{
    if (conn != NULL)
        close(FD(conn));
}
