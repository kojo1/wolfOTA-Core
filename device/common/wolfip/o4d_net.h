/* o4d network layer on wolfIP (non-blocking, no threads).
 *
 * Everything runs in one event loop:
 *     for (;;) { o4d_net_poll(); ...state machines step... ; o4d_net_idle(); }
 * wolfIP moves packets only inside o4d_net_poll() (wolfIP_poll); every other
 * call here returns immediately.
 *
 * This header has no wolfIP types, so the platform's o4d_io (the blocking
 * TCP client of wolfCert and wolfSSL) can include it next to wolfSSL
 * headers.
 */
#ifndef O4D_NET_H
#define O4D_NET_H

#include <stddef.h>
#include <stdint.h>

/* result codes of the non-blocking calls; all non-positive, so the send and
 * recv calls can return a byte count (> 0) in the same int */
#define O4D_NET_OK      0
#define O4D_NET_ERR    (-1)
#define O4D_NET_CLOSED (-2)
#define O4D_NET_AGAIN  (-3)   /* would block: call again after o4d_net_poll() */

/* ---- platform (the board's ENET driver) ---- */
uint64_t o4d_now_ms(void);
/* create the link-layer device and attach it to the stack */
struct wolfIP;
int      o4d_net_platform_init(struct wolfIP* stack);
/* sleep until the next frame or at most ms (WFI until the next tick) */
void     o4d_net_platform_idle(int ms);

/* ---- stack ---- */
int  o4d_net_init(void);
void o4d_net_poll(void);
void o4d_net_idle(void);

/* Bring-up state machine: DHCP, then DNS resolution of the names queued with
 * o4d_net_want_host(). Returns O4D_NET_OK when the network is ready,
 * O4D_NET_AGAIN while in progress, O4D_NET_ERR when a step timed out (it then
 * starts over). */
int  o4d_net_want_host(const char* host);
int  o4d_net_up(void);
/* resolved IPv4 address (host byte order) of a queued name */
int  o4d_net_lookup(const char* host, uint32_t* ip);
void o4d_net_ip_str(uint32_t ip, char out[16]);

/* ---- TCP client sockets ---- */
typedef struct {
    int      fd;
    uint32_t ip;
    uint16_t port;
    int      established;
    uint64_t deadline;      /* connect timeout */
} O4dTcp;

/* start a connection to a resolved host (no wait) */
int  o4d_tcp_open(O4dTcp* t, const char* host, uint16_t port, int timeout_ms);
/* O4D_NET_OK once established, AGAIN while connecting, ERR on failure/timeout */
int  o4d_tcp_progress(O4dTcp* t);
/* bytes moved (> 0), AGAIN, or ERR/CLOSED */
int  o4d_tcp_send(O4dTcp* t, const void* buf, size_t len);
int  o4d_tcp_recv(O4dTcp* t, void* buf, size_t len);
void o4d_tcp_close(O4dTcp* t);

#endif
