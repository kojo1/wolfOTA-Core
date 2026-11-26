/* wolfOTA-Core: EST nonce for the attestation evidence.
 *
 * GET /.well-known/est/getnonce (draft-ietf-lamps-attestation-freshness):
 *   200, application/est-attestation-freshness+json
 *   { "nonce": "<base64url>", "expiry": <seconds> }
 *
 * wolfCert has no call for it yet (an upstream candidate), so this is a
 * small HTTPS GET over wolfSSL. The server checks freshness and single use
 * of the nonce when the CSR arrives; the draft's binding of the two requests
 * to one session is not implemented yet (design notes, section 4).
 */
#include "o4d.h"

#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/coding.h>

#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int tcp_connect(const char* host, int port)
{
    struct addrinfo hints, *res = NULL, *ai;
    char ps[8];
    int fd = -1;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(ps, sizeof(ps), "%d", port);
    if (getaddrinfo(host, ps, &hints, &res) != 0)
        return -1;
    for (ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd >= 0 && connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        if (fd >= 0)
            close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

/* "nonce": "..." -> raw bytes */
static int parse_nonce(const char* body, uint8_t nonce[O4D_NONCE_LEN])
{
    char b64[128];
    const char* p = strstr(body, "\"nonce\"");
    const char* q;
    size_t n, i;
    word32 out_len = O4D_NONCE_LEN;

    if (p == NULL || (p = strchr(p + 7, '"')) == NULL ||
        (q = strchr(p + 1, '"')) == NULL)
        return -1;
    n = (size_t)(q - p - 1);
    if (n == 0 || n + 4 >= sizeof(b64))
        return -1;
    /* base64url -> base64 with padding */
    for (i = 0; i < n; i++) {
        char c = p[1 + i];
        b64[i] = c == '-' ? '+' : (c == '_' ? '/' : c);
    }
    while (i % 4 != 0)
        b64[i++] = '=';
    b64[i] = '\0';
    if (Base64_Decode((const byte*)b64, (word32)i, nonce, &out_len) != 0 ||
        out_len != O4D_NONCE_LEN)
        return -1;
    return 0;
}

int o4d_get_nonce(const uint8_t* trust, size_t trust_len,
                  uint8_t nonce[O4D_NONCE_LEN])
{
    char req[256], rsp[4096];
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int fd, n, total = 0, rc = -1;
    const char* body;

    fd = tcp_connect(O4D_EST_HOST, O4D_EST_PORT);
    if (fd < 0) {
        fprintf(stderr, "[o4d] getnonce: cannot connect to %s:%d\n",
                O4D_EST_HOST, O4D_EST_PORT);
        return -1;
    }
    ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (ctx == NULL ||
        wolfSSL_CTX_load_verify_buffer(ctx, trust, (long)trust_len,
                                       WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS)
        goto out;
    ssl = wolfSSL_new(ctx);
    if (ssl == NULL ||
        wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, O4D_EST_HOST,
                       (word16)strlen(O4D_EST_HOST)) != WOLFSSL_SUCCESS ||
        wolfSSL_check_domain_name(ssl, O4D_EST_HOST) != WOLFSSL_SUCCESS ||
        wolfSSL_set_fd(ssl, fd) != WOLFSSL_SUCCESS)
        goto out;
    if (wolfSSL_connect(ssl) != WOLFSSL_SUCCESS) {
        fprintf(stderr, "[o4d] getnonce: TLS handshake failed (%d)\n",
                wolfSSL_get_error(ssl, 0));
        goto out;
    }
    n = snprintf(req, sizeof(req),
                 "GET /.well-known/est/getnonce HTTP/1.1\r\nHost: %s:%d\r\n"
                 "Accept: application/est-attestation-freshness+json\r\n"
                 "Connection: close\r\n\r\n", O4D_EST_HOST, O4D_EST_PORT);
    if (wolfSSL_write(ssl, req, n) != n)
        goto out;
    while (total < (int)sizeof(rsp) - 1 &&
           (n = wolfSSL_read(ssl, rsp + total, (int)sizeof(rsp) - 1 - total)) > 0)
        total += n;
    rsp[total] = '\0';
    if (strncmp(rsp, "HTTP/1.1 200", 12) != 0) {
        fprintf(stderr, "[o4d] getnonce: %.40s\n", rsp);
        goto out;
    }
    body = strstr(rsp, "\r\n\r\n");
    if (body == NULL || parse_nonce(body + 4, nonce) != 0) {
        fprintf(stderr, "[o4d] getnonce: no nonce in the response\n");
        goto out;
    }
    rc = 0;
out:
    if (ssl != NULL) {
        wolfSSL_shutdown(ssl);
        wolfSSL_free(ssl);
    }
    if (ctx != NULL)
        wolfSSL_CTX_free(ctx);
    close(fd);
    return rc;
}
