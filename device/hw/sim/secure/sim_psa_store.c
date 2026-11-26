/* wolfOTA-Core sim: wolfPSA persistent store (WOLFPSA_CUSTOM_STORE).
 *
 * wolfBoot provides this interface with src/psa_store.c on hardware (the
 * flash key vault). Here each object is a file .store/<type>-<id1>-<id2> in
 * the device directory, written whole on close (rename), so a key is either
 * stored completely or not at all. */
#include <stdint.h>
#include <wolfpsa/psa_store.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define STORE_DIR  ".store"
#define STORE_MAX  (8 * 1024)

struct sim_store {
    char    path[128];
    int     read;
    size_t  len, pos;
    uint8_t buf[STORE_MAX];
};

static void obj_path(char* out, size_t sz, int type, unsigned long id1,
                     unsigned long id2)
{
    snprintf(out, sz, STORE_DIR "/%d-%lx-%lx", type, id1, id2);
}

int wolfPSA_Store_Open(int type, unsigned long id1, unsigned long id2, int read,
                       void** store)
{
    struct sim_store* s;
    FILE* f;

    *store = NULL;
    s = (struct sim_store*)calloc(1, sizeof(*s));
    if (s == NULL)
        return -1;
    obj_path(s->path, sizeof(s->path), type, id1, id2);
    s->read = read;
    if (read) {
        f = fopen(s->path, "rb");
        if (f == NULL) {
            free(s);
            return WOLFPSA_STORE_NOT_AVAILABLE;
        }
        s->len = fread(s->buf, 1, sizeof(s->buf), f);
        fclose(f);
    }
    else if (mkdir(STORE_DIR, 0700) != 0 && errno != EEXIST) {
        free(s);
        return WOLFPSA_STORE_IO_ERROR;
    }
    *store = s;
    return WOLFPSA_STORE_OK;
}

int wolfPSA_Store_OpenSz(int type, unsigned long id1, unsigned long id2, int read,
                         int variableSz, void** store)
{
    (void)variableSz;
    return wolfPSA_Store_Open(type, id1, id2, read, store);
}

int wolfPSA_Store_Close(void* store)
{
    struct sim_store* s = (struct sim_store*)store;
    char tmp[140];
    FILE* f;
    int rc = WOLFPSA_STORE_OK;

    if (s == NULL)
        return WOLFPSA_STORE_OK;
    if (!s->read) {
        snprintf(tmp, sizeof(tmp), "%s.tmp", s->path);
        f = fopen(tmp, "wb");
        if (f == NULL || fwrite(s->buf, 1, s->len, f) != s->len ||
            fclose(f) != 0 || rename(tmp, s->path) != 0)
            rc = WOLFPSA_STORE_IO_ERROR;
    }
    memset(s, 0, sizeof(*s));
    free(s);
    return rc;
}

int wolfPSA_Store_Read(void* store, unsigned char* buffer, int len)
{
    struct sim_store* s = (struct sim_store*)store;
    size_t n;

    if (s == NULL || len < 0)
        return -1;
    n = s->len - s->pos;
    if ((size_t)len < n)
        n = (size_t)len;
    memcpy(buffer, s->buf + s->pos, n);
    s->pos += n;
    return (int)n;
}

int wolfPSA_Store_Write(void* store, unsigned char* buffer, int len)
{
    struct sim_store* s = (struct sim_store*)store;

    if (s == NULL || s->read || len < 0 || s->len + (size_t)len > sizeof(s->buf))
        return -1;
    memcpy(s->buf + s->len, buffer, (size_t)len);
    s->len += (size_t)len;
    return len;
}

int wolfPSA_Store_Remove(int type, unsigned long id1, unsigned long id2)
{
    char path[128];

    obj_path(path, sizeof(path), type, id1, id2);
    if (unlink(path) != 0)
        return errno == ENOENT ? WOLFPSA_STORE_NOT_AVAILABLE : WOLFPSA_STORE_IO_ERROR;
    return WOLFPSA_STORE_OK;
}
