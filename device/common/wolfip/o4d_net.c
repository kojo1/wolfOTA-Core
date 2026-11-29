/* o4d network layer on wolfIP: stack, DHCP + DNS bring-up, TCP helpers.
 * See o4d_net.h. Nothing here blocks; progress happens in o4d_net_poll(). */
#include "wolfip.h"
#include "o4d_net.h"

#include <stdio.h>
#include <string.h>

#define O4D_MAX_HOSTS      4
#define O4D_DHCP_TIMEOUT   15000
#define O4D_DNS_TIMEOUT    10000

static struct wolfIP* g_stack;
static int            g_next_ms;

static struct {
    char     name[64];
    uint32_t ip;
    int      done;
} g_hosts[O4D_MAX_HOSTS];
static int g_nhosts;

static enum { NET_INIT, NET_DHCP, NET_DNS, NET_READY } g_state;
static uint64_t g_deadline;
static int      g_dns_idx = -1;     /* host being resolved */
static uint16_t g_dns_id;
static volatile uint32_t g_dns_answer;

void o4d_net_ip_str(uint32_t ip, char out[16])
{
    iptoa(ip, out);
}

int o4d_net_init(void)
{
    wolfIP_init_static(&g_stack);
    if (g_stack == NULL || o4d_net_platform_init(g_stack) != 0) {
        fprintf(stderr, "[net] wolfIP: link device initialization failed\n");
        return -1;
    }
    g_state = NET_INIT;
    return 0;
}

void o4d_net_poll(void)
{
    g_next_ms = wolfIP_poll(g_stack, o4d_now_ms());
}

void o4d_net_idle(void)
{
    int ms = g_next_ms;
    if (ms <= 0 || ms > 5)
        ms = 5;     /* the application state machines also have timers */
    o4d_net_platform_idle(ms);
}

int o4d_net_want_host(const char* host)
{
    int i;
    for (i = 0; i < g_nhosts; i++)
        if (strcmp(g_hosts[i].name, host) == 0)
            return 0;
    if (g_nhosts >= O4D_MAX_HOSTS)
        return -1;
    snprintf(g_hosts[g_nhosts].name, sizeof(g_hosts[0].name), "%s", host);
    g_hosts[g_nhosts].done = 0;
    g_nhosts++;
    return 0;
}

int o4d_net_lookup(const char* host, uint32_t* ip)
{
    int i;
    for (i = 0; i < g_nhosts; i++) {
        if (strcmp(g_hosts[i].name, host) == 0 && g_hosts[i].done) {
            *ip = g_hosts[i].ip;
            return 0;
        }
    }
    /* dotted quad needs no lookup */
    if (host[0] >= '0' && host[0] <= '9') {
        *ip = atoip4(host);
        return 0;
    }
    return -1;
}

/* Optional build-time host table, "name=a.b.c.d,name=a.b.c.d" (O4D_STATIC_HOSTS):
 * for a lab network whose DNS does not know the service names. TLS still
 * checks the names against the server certificates. */
static int static_host(const char* host, uint32_t* ip)
{
#ifdef O4D_STATIC_HOSTS
    const char* p = O4D_STATIC_HOSTS;
    size_t n = strlen(host);

    while (*p) {
        if (strncmp(p, host, n) == 0 && p[n] == '=') {
            char q[16];
            size_t k = 0;
            p += n + 1;
            while (*p && *p != ',' && k < sizeof(q) - 1)
                q[k++] = *p++;
            q[k] = 0;
            *ip = atoip4(q);
            return 1;
        }
        while (*p && *p != ',')
            p++;
        if (*p == ',')
            p++;
    }
#else
    (void)host; (void)ip;
#endif
    return 0;
}

/* wolfIP's DNS callback has no context; one query is in flight at a time */
static void dns_cb(uint32_t ip)
{
    g_dns_answer = ip;
}

int o4d_net_up(void)
{
    char a[16], b[16], c[16];
    ip4 ip, mask, gw, dns;
    int i, rc;

    switch (g_state) {
    case NET_INIT:
        if (dhcp_client_init(g_stack) < 0 && !dhcp_client_is_running(g_stack))
            return O4D_NET_ERR;
        printf("[net] wolfIP: link up, DHCP discover\n");
        g_deadline = o4d_now_ms() + O4D_DHCP_TIMEOUT;
        g_state = NET_DHCP;
        return O4D_NET_AGAIN;

    case NET_DHCP:
        if (!dhcp_bound(g_stack)) {
            if (o4d_now_ms() > g_deadline) {
                fprintf(stderr, "[net] DHCP timed out, retrying\n");
                g_state = NET_INIT;
                return O4D_NET_ERR;
            }
            return O4D_NET_AGAIN;
        }
        wolfIP_ipconfig_get(g_stack, &ip, &mask, &gw);
        dns = 0;
        wolfIP_dns_server_get(g_stack, &dns);
        iptoa(ip, a); iptoa(gw, b); iptoa(dns, c);
        printf("[net] wolfIP: DHCP bound %s gateway %s DNS %s\n", a, b, c);
        g_state = NET_DNS;
        g_dns_idx = -1;
        return O4D_NET_AGAIN;

    case NET_DNS:
        if (g_dns_idx >= 0) {
            if (g_dns_answer != 0) {
                g_hosts[g_dns_idx].ip = g_dns_answer;
                g_hosts[g_dns_idx].done = 1;
                iptoa(g_dns_answer, a);
                printf("[net] DNS %s -> %s\n", g_hosts[g_dns_idx].name, a);
                g_dns_idx = -1;
            }
            else if (o4d_now_ms() > g_deadline) {
                fprintf(stderr, "[net] DNS lookup of %s timed out, retrying\n",
                        g_hosts[g_dns_idx].name);
                g_dns_idx = -1;
                return O4D_NET_ERR;
            }
            else
                return O4D_NET_AGAIN;
        }
        for (i = 0; i < g_nhosts; i++) {
            if (g_hosts[i].done)
                continue;
            if (static_host(g_hosts[i].name, &g_hosts[i].ip)) {
                g_hosts[i].done = 1;
                iptoa(g_hosts[i].ip, a);
                printf("[net] %s -> %s (static host table)\n", g_hosts[i].name, a);
                continue;
            }
            g_dns_answer = 0;
            rc = nslookup(g_stack, g_hosts[i].name, &g_dns_id, dns_cb);
            if (rc == -16)
                return O4D_NET_AGAIN;   /* previous query still in flight */
            if (rc < 0) {
                fprintf(stderr, "[net] nslookup %s failed (%d)\n",
                        g_hosts[i].name, rc);
                return O4D_NET_ERR;
            }
            g_dns_idx = i;
            g_deadline = o4d_now_ms() + O4D_DNS_TIMEOUT;
            return O4D_NET_AGAIN;
        }
        g_state = NET_READY;
        return O4D_NET_OK;

    case NET_READY:
        return O4D_NET_OK;
    }
    return O4D_NET_ERR;
}

/* ---- TCP ---------------------------------------------------------------- */

static void sockaddr_of(const O4dTcp* t, struct wolfIP_sockaddr_in* sin)
{
    memset(sin, 0, sizeof(*sin));
    sin->sin_family = AF_INET;
    sin->sin_port = ee16(t->port);
    sin->sin_addr.s_addr = ee32(t->ip);
}

int o4d_tcp_open(O4dTcp* t, const char* host, uint16_t port, int timeout_ms)
{
    struct wolfIP_sockaddr_in sin;
    int rc;

    memset(t, 0, sizeof(*t));
    t->fd = -1;
    if (o4d_net_lookup(host, &t->ip) != 0) {
        fprintf(stderr, "[net] %s is not resolved\n", host);
        return O4D_NET_ERR;
    }
    t->port = port;
    t->fd = wolfIP_sock_socket(g_stack, AF_INET, IPSTACK_SOCK_STREAM, 0);
    if (t->fd < 0) {
        fprintf(stderr, "[net] no free TCP socket\n");
        return O4D_NET_ERR;
    }
    t->deadline = o4d_now_ms() + (uint64_t)timeout_ms;
    sockaddr_of(t, &sin);
    rc = wolfIP_sock_connect(g_stack, t->fd, (struct wolfIP_sockaddr*)&sin,
                             sizeof(sin));
    if (rc == 0)
        t->established = 1;
    else if (rc != -WOLFIP_EAGAIN) {
        o4d_tcp_close(t);
        return O4D_NET_ERR;
    }
    return O4D_NET_OK;
}

int o4d_tcp_progress(O4dTcp* t)
{
    struct wolfIP_sockaddr_in sin;
    int rc;

    if (t->fd < 0)
        return O4D_NET_ERR;
    if (t->established)
        return O4D_NET_OK;
    if (o4d_now_ms() > t->deadline)
        return O4D_NET_ERR;
    /* calling connect again reports the state (0 = established); after a RST
     * the socket is CLOSED and connect would start over, which the deadline
     * bounds */
    sockaddr_of(t, &sin);
    rc = wolfIP_sock_connect(g_stack, t->fd, (struct wolfIP_sockaddr*)&sin,
                             sizeof(sin));
    if (rc == 0) {
        t->established = 1;
        return O4D_NET_OK;
    }
    return rc == -WOLFIP_EAGAIN ? O4D_NET_AGAIN : O4D_NET_ERR;
}

int o4d_tcp_send(O4dTcp* t, const void* buf, size_t len)
{
    int rc = o4d_tcp_progress(t);
    if (rc != O4D_NET_OK)
        return rc;
    rc = wolfIP_sock_send(g_stack, t->fd, buf, len, 0);
    if (rc > 0)
        return rc;
    if (rc == -WOLFIP_EAGAIN || rc == 0)
        return O4D_NET_AGAIN;
    return O4D_NET_CLOSED;
}

int o4d_tcp_recv(O4dTcp* t, void* buf, size_t len)
{
    int rc = o4d_tcp_progress(t);
    if (rc != O4D_NET_OK)
        return rc;
    rc = wolfIP_sock_recv(g_stack, t->fd, buf, len, 0);
    if (rc > 0)
        return rc;
    if (rc == -WOLFIP_EAGAIN)
        return O4D_NET_AGAIN;
    return O4D_NET_CLOSED;   /* 0 = orderly close, < 0 = reset/not connected */
}

void o4d_tcp_close(O4dTcp* t)
{
    if (t->fd >= 0)
        wolfIP_sock_close(g_stack, t->fd);
    t->fd = -1;
    t->established = 0;
}
