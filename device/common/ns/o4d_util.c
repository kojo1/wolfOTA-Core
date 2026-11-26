/* wolfOTA-Core: helpers of the device application */
#include "o4d.h"

#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/sha256.h>

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void o4d_hex(char* out, const uint8_t* in, size_t len)
{
    static const char h[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        out[2 * i] = h[in[i] >> 4];
        out[2 * i + 1] = h[in[i] & 0xF];
    }
    out[2 * len] = '\0';
}

/* device id = "dev-" + 12 hex of SHA-256(DeviceID public point), as the
 * secure side and the verifier compute it */
int o4d_device_id(const uint8_t* devid_cert, size_t len, char* out, size_t sz)
{
    DecodedCert dc;
    ecc_key k;
    uint8_t spki[160], pt[65], h[32];
    word32 spki_len = sizeof(spki), pt_len = sizeof(pt), idx = 0;
    char hx[13];
    int rc = -1;

    wc_InitDecodedCert(&dc, devid_cert, (word32)len, NULL);
    wc_ecc_init(&k);
    if (wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL) == 0 &&
        wc_GetPubKeyDerFromCert(&dc, spki, &spki_len) == 0 &&
        wc_EccPublicKeyDecode(spki, &idx, &k, spki_len) == 0 &&
        wc_ecc_export_x963(&k, pt, &pt_len) == 0 &&
        wc_Sha256Hash(pt, pt_len, h) == 0) {
        o4d_hex(hx, h, 6);
        snprintf(out, sz, "dev-%s", hx);
        rc = 0;
    }
    wc_ecc_free(&k);
    wc_FreeDecodedCert(&dc);
    return rc;
}

int o4d_read_file(const char* path, uint8_t** data, size_t* len)
{
    FILE* f = fopen(path, "rb");
    long n;

    *data = NULL;
    if (f == NULL)
        return -1;
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0 || (*data = malloc((size_t)n + 1)) == NULL ||
        fread(*data, 1, (size_t)n, f) != (size_t)n) {
        fclose(f);
        free(*data);
        *data = NULL;
        return -1;
    }
    (*data)[n] = 0;
    *len = (size_t)n;
    fclose(f);
    return 0;
}

int o4d_write_file(const char* path, const uint8_t* data, size_t len, int mode)
{
    char tmp[512];
    int fd, ok;

    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0)
        return -1;
    ok = write(fd, data, len) == (ssize_t)len;
    ok = (close(fd) == 0) && ok;
    return (ok && rename(tmp, path) == 0) ? 0 : -1;
}
