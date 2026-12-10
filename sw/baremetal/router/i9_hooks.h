/* lwIP hooks of the i9plus router firmware (included by lwIP through LWIP_HOOK_FILENAME). */
#ifndef I9_HOOKS_H
#define I9_HOOKS_H

struct pbuf;
struct ip_hdr;
struct netif;
struct tcp_pcb_listen;
struct udp_pcb;

/* Terminate LAN TCP (and UDP/53) addressed to other hosts: transparent proxy / DNS hijack. */
int i9_ip4_intercept(struct pbuf *p, const struct ip_hdr *iphdr, struct netif *inp);
/* Listener for intercepted connections (NULL: none -> RST). */
struct tcp_pcb_listen *i9_tcp_catchall(struct netif *inp);
/* Receiver of intercepted LAN datagrams no other pcb takes (NULL: none). */
struct udp_pcb *i9_udp_catchall(struct netif *inp);
/* ICMP echo NAT (nat_icmp.c): 1 when the packet was taken. */
int i9_ip4_input(struct pbuf *p, struct netif *inp);
/* Ref-counted zero-copy slice of `owner` for tcp_write_ref(). */
struct pbuf *i9_pbuf_slice(struct pbuf *owner, const void *ptr, unsigned short len);

#endif
