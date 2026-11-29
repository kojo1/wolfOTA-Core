/* wolfIP configuration for o4d on hardware (included by wolfIP as
 * "config.h").
 *
 * RAM: every socket owns an RX and a TX buffer statically. TCP sockets use
 * RXBUF_SIZE / TXBUF_SIZE; UDP and ICMP use RXBUF_UDP_SIZE ... TXBUF_ICMP_SIZE
 * (patches/0001-per-type-socket-buffer-sizes.patch; undefined ones fall back
 * to the TCP sizes, as in stock wolfIP where all types share them).
 *
 * o4d uses one TCP connection at a time: EST /getnonce, then
 * /simpleenroll. wolfIP reclaims a socket lingering in TIME_WAIT / FIN_WAIT
 * when the table is full, so the next connection can reuse the slot.
 * UDP: DHCP (open for lease renewals) + DNS. ICMP: not used (the stack
 * answers ping without a socket).
 * Each socket also carries TCP_OOO_MAX_SEGS out-of-order segments of a full
 * MSS in the socket union, UDP and ICMP ones too (patches/0002); one is
 * enough here, more out-of-order segments are dropped and retransmitted.
 * RXBUF_SIZE is the TCP receive window: 8 KB keeps ~5 segments in flight for
 * the EST responses. TXBUF_SIZE holds queued segments with their headers
 * until acknowledged; o4d's largest message is the CSR (~2 KB). */
#ifndef WOLF_CONFIG_H
#define WOLF_CONFIG_H

#define CONFIG_IPFILTER 0
#define ETHERNET
#define LINK_MTU 1536
#define LINK_MTU_MIN 64U

#ifndef MAX_TCPSOCKETS
#define MAX_TCPSOCKETS 1
#endif
#ifndef MAX_UDPSOCKETS
#define MAX_UDPSOCKETS 2     /* DHCP (kept open for lease renewal) + DNS */
#endif
#ifndef MAX_ICMPSOCKETS
#define MAX_ICMPSOCKETS 0
#endif
#ifndef TCP_OOO_MAX_SEGS
#define TCP_OOO_MAX_SEGS 1
#endif
/* DHCP/DNS/ICMP need one frame (LINK_MTU) plus a descriptor at a time */
#ifndef RXBUF_UDP_SIZE
#define RXBUF_UDP_SIZE  2048
#endif
#ifndef TXBUF_UDP_SIZE
#define TXBUF_UDP_SIZE  2048
#endif
#ifndef RXBUF_ICMP_SIZE
#define RXBUF_ICMP_SIZE 2048
#endif
#ifndef TXBUF_ICMP_SIZE
#define TXBUF_ICMP_SIZE 2048
#endif
#ifndef RXBUF_SIZE
#define RXBUF_SIZE (8 * 1024)
#endif
#ifndef TXBUF_SIZE
#define TXBUF_SIZE (4 * 1024)
#endif

#define WOLFIP_POSIX_TCPDUMP 0
#define WOLFIP_USE_VDE 0
#define MAX_NEIGHBORS 8
#define WOLFIP_MAX_INTERFACES 1
#define WOLFIP_RAWSOCKETS 0
#define WOLFIP_MAX_RAWSOCKETS 1
#define WOLFIP_PACKET_SOCKETS 0
#define WOLFIP_MAX_PACKETSOCKETS 1
#define WOLFIP_ENABLE_FORWARDING 0
#define WOLFIP_ENABLE_LOOPBACK 0
#define WOLFIP_ENABLE_TFTP 0
#define WOLFIP_VLAN 0
#define WOLFIP_VLAN_MAX 1

#endif
