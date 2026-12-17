/* lwIP configuration of the i9plus bare-metal router (8 MB RAM, raw API, no OS). */
#ifndef LWIPOPTS_H
#define LWIPOPTS_H

#define NO_SYS                      1
#define SYS_LIGHTWEIGHT_PROT        0
#define LWIP_SOCKET                 0
#define LWIP_NETCONN                0
#define LWIP_NETIF_API              0

/* Memory: no fixed pools. lwIP allocates its pcbs, segments and buffers from the firmware's
 * allocator (pc_alloc: slabs + large blocks), the heap the proxy uses for its connection records,
 * sessions and UDP flows: TCP and UDP share all the RAM and their numbers follow the free memory
 * (the proxy admits new connections/flows above a reserve and pauses data above another one).
 * The MEMP_NUM_* values below are only statistics bounds. */
#define MEM_ALIGNMENT               4
#define MEM_CUSTOM_ALLOCATOR        1
#define MEMP_MEM_MALLOC             1
#define MEM_SIZE                    (4 * 1024 * 1024)
#include <stddef.h>
void *pc_alloc(size_t size);
void  pc_free(void *p);
void *pc_calloc(size_t n, size_t size);
#define MEM_CUSTOM_MALLOC(s)        pc_alloc(s)
#define MEM_CUSTOM_FREE(p)          pc_free(p)
#define MEM_CUSTOM_CALLOC(n, s)     pc_calloc(n, s)
#define MEMP_NUM_PBUF               4096
#define MEMP_NUM_RAW_PCB            0
#define MEMP_NUM_UDP_PCB            8192
#define MEMP_NUM_TCP_PCB            16384
#define MEMP_NUM_TCP_PCB_LISTEN     4
#define MEMP_NUM_TCP_SEG            32768
#define MEMP_NUM_ARP_QUEUE          64
#define MEMP_NUM_SYS_TIMEOUT        20
#include <generated/soc.h>
#ifdef ETHDMA_NBUFS
/* RX frames are the MAC's DMA buffers lent to lwIP (custom pbufs); the pool only holds frames
 * copied when the MAC runs low on buffers. TCP/UDP checksums: hardware (per-netif control). */
#define PBUF_POOL_SIZE              4096            /* (allocated on demand) */
#define LWIP_CHECKSUM_CTRL_PER_NETIF 1
#else
#define PBUF_POOL_SIZE              384             /* RX buffers */
#endif
#define LWIP_SUPPORT_CUSTOM_PBUF    1
#define PBUF_POOL_BUFSIZE           1600
#define ETH_PAD_SIZE                2               /* 4-byte aligned IP headers (no misaligned accesses) */

/* Protocols. */
#define LWIP_IPV4                   1
#define LWIP_IPV6                   0
#define LWIP_ARP                    1
#define ARP_TABLE_SIZE              64
#define ARP_QUEUEING                1
#define LWIP_ETHERNET               1
#define IP_FORWARD                  0
#define IP_REASSEMBLY               1               /* Large UDP replies (DNS, proxied UDP) */
#define IP_FRAG                     1               /* Proxied datagrams near the MTU */
#define IP_REASS_MAX_PBUFS          64
#define MEMP_NUM_REASSDATA          8
#define MEMP_NUM_FRAG_PBUF          32
#define LWIP_ICMP                   1
#define LWIP_RAW                    0
#define LWIP_UDP                    1
#define LWIP_TCP                    1
#define LWIP_DHCP                   1
/* No ARP check of the leased WAN address (RFC 5227 probes: 5-9 s before the address is used, at every
 * boot; the upstream's DHCP server is the authority, as for OpenWrt's udhcpc). */
#define LWIP_DHCP_DOES_ACD_CHECK    0
#define LWIP_DNS                    1
#define DNS_TABLE_SIZE              8
#define DNS_MAX_SERVERS             2
#define LWIP_IGMP                   0
#define LWIP_AUTOIP                 0

/* TCP. */
#define TCP_MSS                     1460
#define TCP_MSL                     10000           /* TIME-WAIT 20 s: pcbs return to the shared heap sooner */
#define LWIP_WND_SCALE              1
#define TCP_RCV_SCALE               6               /* Windows up to 4 MB (64-byte units) */
#define TCP_WND                     (44 * TCP_MSS)  /* 63 KB at first: the proxy grows a connection's
                                                       (lwip-patches/0006 rcv_wnd_max) with its RTT */
#define TCP_SND_BUF                 (64 * TCP_MSS)  /* 93 KB TX flight window (grown likewise) */
#define TCP_SND_QUEUELEN            4096            /* (Bound only: the send buffers decide) */
#define TCP_LISTEN_BACKLOG          1
#define LWIP_TCP_KEEPALIVE          1
#define TCP_QUEUE_OOSEQ             1
#define LWIP_TCP_SACK_OUT           1               /* Losses on long paths: the sender resends only them */
/* Our sending side: the peer's SACKs drive the recovery (lwip-patches/0008). Without, a burst of
 * losses toward a client (a slow NIC, Wi-Fi) ended in time-outs and resending all in flight, and
 * macOS's duplicate ACKs (window shrunk by the out-of-order data) never started fast recovery. */
#ifndef LWIP_TCP_SACK_RECOVERY
#define LWIP_TCP_SACK_RECOVERY      1
#endif
/* (lwip-patches/0012: an ACK SACKing new data counts as a duplicate ACK even while the receiver's
 * window grows; early retransmit (RFC 5827) when fewer than 4 frames are in flight and nothing new
 * waits: TCP_EARLY_RETRANSMIT; in recovery the window grows by a frame per duplicate ACK, not by an
 * offloaded segment: TCP_SACK_FRAME_INFLATE. Both default 1.) */
/* 100 ms slow timer: time-outs of 300 ms on a LAN (3 ticks: lwIP's floor), not 1.5 s. */
#ifndef TCP_TMR_INTERVAL
#define TCP_TMR_INTERVAL            50
#endif
/* Congestion control of what we send (lwip-patches/0017, core/tcp_cc.c), per connection: CUBIC or
 * BBR with tcp_cc_set() (the proxy's remote side), else lwIP's NewReno. Paced segments: tcp_cc_poll(). */
#ifndef LWIP_TCP_CC
#define LWIP_TCP_CC                 1
#endif
#include <stdint.h>
uint32_t i9_now_us(void);
#define TCP_CC_US()                 i9_now_us()
/* Memory short: received data is not taken, as if lost (lwip-patches/0018): the windows promise more
 * than there is (proxy_lwip.c WND_BUDGET, i9_rx_refuse()). */
#ifndef NO_RX_REFUSE
struct tcp_pcb;
int i9_rx_refuse(struct tcp_pcb *pcb, int out_of_order);
#define TCP_RX_REFUSE(pcb, ooo)     i9_rx_refuse(pcb, ooo)
#endif
#define LWIP_TCP_PCB_HASH           1               /* Connection index (lwip-patches/0003): O(1) demux with ~2000 pcbs */
/* TCP timer passes in slices (lwip-patches/0015): with thousands of connections one pass over the
 * pcbs took up to ~10 ms; it now stops when the main loop's time for timers (TMR_TIME_US, main.c)
 * is used up and goes on in the next loops (tcp_tmr_more). */
#define TCP_TMR_SLICE               1
int i9_tmr_over(void);
#define TCP_TMR_OVER()              i9_tmr_over()
#define LWIP_TCP_ZEROCOPY_REF       1               /* Ref-counted zero-copy tcp_write_ref (lwip-patches/0004) */

/* Netif. */
#define LWIP_NETIF_STATUS_CALLBACK  1
#define LWIP_NETIF_LINK_CALLBACK    0
#define LWIP_NETIF_HOSTNAME         1
#define LWIP_SINGLE_NETIF           0
#define LWIP_HAVE_LOOPIF            1               /* 127.0.0.1: chained proxies (proxy_lwip.c) */
#define LWIP_NETIF_LOOPBACK         1

/* SNTP (protocols with timestamps: VMess, Shadowsocks 2022). */
#define SNTP_SERVER_DNS             1
#define SNTP_STARTUP_DELAY          0
#define SNTP_RECV_TIMEOUT           3000
#define SNTP_RETRY_TIMEOUT          5000
#define SNTP_UPDATE_DELAY           (3600 * 1000)
#define SNTP_SET_SYSTEM_TIME(sec)   i9_set_time(sec)
#include <stdint.h>
void i9_set_time(uint32_t unix_sec);

/* Checks / stats / debug: only the heap and pool usage (the proxy's back-pressure). */
#define LWIP_STATS                  1
#define LWIP_STATS_DISPLAY          0
#define MEM_STATS                   0               /* Free memory: pc_heap_free() */
#define MEMP_STATS                  0
#define LINK_STATS                  0
#define ETHARP_STATS                0
#define IP_STATS                    0
#define IPFRAG_STATS                0
#define ICMP_STATS                  0
#define IGMP_STATS                  0
#define UDP_STATS                   0
#define TCP_STATS                   0
#define SYS_STATS                   0
#define MIB2_STATS                  0
#define LWIP_DEBUG                  0
#define LWIP_NOASSERT_ON_ERROR      1
#define CHECKSUM_CHECK_IP           1
#define CHECKSUM_CHECK_TCP          1
#define CHECKSUM_CHECK_UDP          1

/* Transparent proxy hooks (lwip-patches/0001-transparent-tcp-interception.patch). */
#define LWIP_HOOK_FILENAME          "i9_hooks.h"
#define LWIP_HOOK_IP4_INTERCEPT(p, iphdr, inp) i9_ip4_intercept(p, iphdr, inp)
#define LWIP_HOOK_TCP_CATCHALL(inp)            i9_tcp_catchall(inp)
#define LWIP_HOOK_UDP_CATCHALL(inp)            i9_udp_catchall(inp)
#define LWIP_HOOK_IP4_INPUT(p, inp)            i9_ip4_input(p, inp)

#endif
