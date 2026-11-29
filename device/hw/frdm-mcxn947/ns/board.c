/* wolfOTA-Core on FRDM-MCXN947: the board around the device application
 * (non-secure, bare metal, newlib).
 *
 *   main()        clock, PSA client, network, then o4d_run()
 *   console       printf -> LPUART4 (the MCU-Link VCOM), set up by wolfBoot
 *   trust anchor  the EST server's CA, built in (o4d_trust.h, generated from
 *                 the running server's trust volume)
 *   time          build time + uptime (certificate validity checks)
 *   entropy       wolfSSL's DRBG seeded with psa_generate_random()
 *
 * Everything the application keeps across resets (the TLS key, the device
 * certificate) is in the secure side's PSA Crypto and Protected Storage;
 * the non-secure side cannot write flash.
 */
#include "fsl_common.h"
#include "fsl_clock.h"

#include "o4d.h"
#include "o4d_sec.h"
#include "o4d_net.h"
#include "o4d_trust.h"          /* generated: O4D_TRUST_PEM */

#include <psa/crypto.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>

uint32_t SystemCoreClock;            /* from the clock tree wolfBoot configured */

#ifndef O4D_BUILD_EPOCH
#define O4D_BUILD_EPOCH 1795000000LL
#endif

extern void o4d_clock_init(void);    /* net_mcxn.c: SysTick */

/* ---- device id (the MAC address is derived from it) ---------------------- */

static char g_id[32] = "unknown";

const char* o4d_board_device_id(void)
{
    return g_id;
}

/* ---- main ------------------------------------------------------------------- */

int main(void)
{
    static uint8_t devid[1024];
    size_t n = 0;
    int rc;

    SystemCoreClock = CLOCK_GetCoreSysClkFreq();
    o4d_clock_init();
    printf("\n[board] FRDM-MCXN947: o4d in the non-secure world (wolfBoot TrustZone)\n");
    if (psa_crypto_init() != PSA_SUCCESS)
        printf("[board] psa_crypto_init failed\n");
    if (o4d_sec_get_dice_cert(O4D_CERT_DEVICEID, devid, sizeof(devid), &n) == 0)
        (void)o4d_device_id(devid, n, g_id, sizeof(g_id));
    if (o4d_net_init() != 0)
        printf("[board] network init failed\n");

    rc = o4d_run();
    printf("[board] o4d finished (%d)\n", rc);
    for (;;)
        __WFI();
}

/* ---- trust anchor --------------------------------------------------------- */

int o4d_platform_trust(const uint8_t** pem, size_t* len)
{
    *pem = (const uint8_t*)O4D_TRUST_PEM;
    *len = sizeof(O4D_TRUST_PEM) - 1;
    return 0;
}

/* ---- entropy ---------------------------------------------------------------- */

int o4d_rand_seed(unsigned char* out, unsigned int sz)
{
    return psa_generate_random(out, sz) == PSA_SUCCESS ? 0 : -1;
}

/* wolfIP: ephemeral ports, ISNs, DHCP/DNS transaction ids */
uint32_t wolfIP_getrandom(void)
{
    uint32_t r = 0;
    psa_generate_random((uint8_t*)&r, sizeof(r));
    return r;
}

/* ---- heap: newlib's malloc grows into [_end, stack - reserve) only ------ */

#define STACK_RESERVE (16 * 1024)
extern char _end, _end_stack;

void* _sbrk(ptrdiff_t incr)
{
    static char* brk = &_end;
    static int warned;
    char* prev = brk;

    if ((uintptr_t)brk + incr > (uintptr_t)&_end_stack - STACK_RESERVE) {
        if (!warned) {
            warned = 1;
            printf("[board] heap exhausted (%u bytes in use)\n",
                   (unsigned)(brk - &_end));
        }
        errno = ENOMEM;
        return (void*)-1;
    }
    brk += incr;
    return prev;
}

/* ---- console and the rest of newlib's system calls ------------------------ */

static void uart_putc(char c)
{
    while ((LPUART4->STAT & LPUART_STAT_TDRE_MASK) == 0)
        ;
    LPUART4->DATA = (uint8_t)c;
}

int _write(int fd, const char* buf, int len)
{
    int i;
    if (fd != 1 && fd != 2) {
        errno = EBADF;
        return -1;
    }
    for (i = 0; i < len; i++) {
        if (buf[i] == '\n')
            uart_putc('\r');
        uart_putc(buf[i]);
    }
    return len;
}

int _read(int fd, char* buf, int len)   { (void)fd; (void)buf; (void)len; return 0; }
int _close(int fd)                      { (void)fd; return -1; }
int _lseek(int fd, int off, int whence) { (void)fd; (void)off; (void)whence; return 0; }
int _isatty(int fd)                     { return fd < 3; }
int _open(const char* p, int f, int m)  { (void)p; (void)f; (void)m; errno = ENOENT; return -1; }
int _getpid(void)                       { return 1; }
int _kill(int pid, int sig)             { (void)pid; (void)sig; errno = EINVAL; return -1; }
void _exit(int rc)                      { (void)rc; for (;;) __WFI(); }

int _fstat(int fd, struct stat* st)
{
    memset(st, 0, sizeof(*st));
    st->st_mode = S_IFCHR;
    (void)fd;
    return 0;
}

/* ---- time ------------------------------------------------------------------- */

int _gettimeofday(struct timeval* tv, void* tz)
{
    uint64_t ms = o4d_now_ms();
    (void)tz;
    tv->tv_sec = (time_t)(O4D_BUILD_EPOCH + (int64_t)(ms / 1000));
    tv->tv_usec = (suseconds_t)((ms % 1000) * 1000);
    return 0;
}
