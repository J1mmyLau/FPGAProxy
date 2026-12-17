/*
 * proxy-core: pluggable proxy protocols.
 *
 * A protocol is a stream codec between the plaintext of the intercepted (LAN) connection and the
 * bytes exchanged with the proxy server. It does no I/O and keeps no data buffers (a session is a
 * few hundred bytes of state, so a small router can hold thousands), and the same plug-in runs on
 * the Linux (sockets/epoll) and bare-metal (lwIP) front ends.
 *
 *   upstream   : tx_max(cap) = plaintext accepted for an output of `cap` bytes (0: not now, e.g.
 *                waiting for a handshake reply; PC_PASS: plaintext goes out unchanged, no tx()
 *                call needed). tx(in, len, out, cap) encodes; len == 0 flushes protocol bytes
 *                (request header) when the client has nothing to send yet (server-first
 *                application protocols). tx_close() (optional) returns trailer bytes for the FIN.
 *   downstream : decoding is done in place in a caller buffer: rx_need() = contiguous bytes the
 *                next step needs (0: any amount; PC_PASS: the bytes are plaintext, forward them
 *                unchanged). rx(buf, len) decodes buf[0..len) (exactly `need` bytes for a step
 *                with need > 0, any amount >= 1 otherwise) and returns the bytes consumed (<0:
 *                protocol/authentication error) with the plaintext it produced (*out inside buf,
 *                *out_len <= consumed).
 *   A session is plain data without pointers into itself: the front end may snapshot it (memcpy)
 *   and restore it to undo an encode/decode whose output could not be queued.
 */
#ifndef PC_PROTO_H
#define PC_PROTO_H

#include <stddef.h>
#include <stdint.h>

#define PC_PASS          ((size_t)-1)
#define PC_RX_STEP_MAX   (65535 + 32)     /* Largest rx step of any protocol (SS 2022 chunk). */
#define PC_SESS_MAX      1024             /* Largest session (front ends keep a snapshot). */

/* Destination (SOCKS5 address format). */
#define PC_ATYP_IPV4   1
#define PC_ATYP_DOMAIN 3
#define PC_ATYP_IPV6   4
typedef struct {
    uint8_t  atyp;
    uint8_t  alen;          /* Address length (4, 16 or domain length). */
    uint8_t  addr[255];
    uint16_t port;          /* Host order. */
} pc_target_t;

/* Serialize as SOCKS5 address (atyp | addr | port BE). Returns length. */
size_t pc_target_encode(const pc_target_t *t, uint8_t *out);

typedef struct pc_proto pc_proto_t;

/* An outbound (one entry of the "proxies:" list). */
typedef struct {
    char              name[32];
    const pc_proto_t *proto;
    char              server[64];
    uint16_t          port;
    uint8_t           udp;         /* "udp: true": relay UDP through it (when the protocol can). */
    int16_t           dialer;      /* "dialer-proxy": its connections go through this target (outbound
                                      or group) + 1 to the server; 0: directly. TCP only. */
    void             *cfg;         /* Protocol specific, built by proto->configure(). */
} pc_outbound_t;

struct pc_proto {
    const char *type;              /* Config "type:" value, e.g. "ss". */
    size_t      sess_size;
    /* Leading bytes of the session that rx() / tx() steps change (the rest is set once, or
     * re-derived identically when a step is replayed); 0: all of it. A caller that may have to
     * undo a step saves / restores only these. */
    size_t      snap_size;
    /* Configuration: called for every key/value of the outbound, then with key == NULL to
     * validate/finish. Returns <0 on error (msg set). */
    int  (*configure)(pc_outbound_t *ob, const char *key, const char *val, const char **msg);
    /* dst == NULL: server role (tests; not every protocol has one). <0: cannot start now. */
    int  (*init)(void *sess, const pc_outbound_t *ob, const pc_target_t *dst);
    size_t (*tx_max)(void *sess, size_t cap);
    size_t (*tx)(void *sess, const uint8_t *in, size_t len, uint8_t *out, size_t cap);
    size_t (*tx_close)(void *sess, uint8_t *out, size_t cap);           /* May be NULL. */
    size_t (*rx_need)(void *sess);
    long   (*rx)(void *sess, uint8_t *buf, size_t len, uint8_t **out, size_t *out_len);
    /* Optional: nonzero when the next rx() step (resp. tx()) reads its input only through AEADs of
     * the pc_aead algorithms, so the caller may leave it scattered (pc_aead_sg_begin()). */
    int    (*rx_sg)(void *sess);
    int    (*tx_sg)(void *sess);

    /* UDP (optional, all NULL: no UDP over this protocol).
     * Datagram protocols (ss): a session per LAN source socket (udp_sess_size bytes), packets go
     * to the server's UDP port. udp_encode() wraps a datagram for `dst` (<= cap, 0: error),
     * udp_decode() unwraps a reply in place: payload length (<0: drop), its source in *src.
     * Stream protocols (vmess) carry UDP in a TCP stream instead: the front end opens one per
     * (source, destination) with init_udp() and passes each datagram through tx() / rx() as one
     * chunk (datagrams up to PC_UDP_STREAM_MAX). */
    size_t udp_sess_size;
    int    (*udp_init)(void *us, const pc_outbound_t *ob);
    size_t (*udp_encode)(void *us, const pc_target_t *dst, const uint8_t *in, size_t len,
                         uint8_t *out, size_t cap);
    long   (*udp_decode)(void *us, uint8_t *buf, size_t len, pc_target_t *src, uint8_t **out);
    int    (*init_udp)(void *sess, const pc_outbound_t *ob, const pc_target_t *dst);

    /* Optional. fini(): releases what init() allocated (called before the session is freed, also
     * when init() failed). tx_want(): nonzero when tx(NULL, 0) has protocol bytes to send that an
     * rx() step produced (e.g. a TLS client's second flight), so the front end runs the upstream
     * side after a downstream step even when the client has nothing to send. */
    void   (*fini)(void *sess);
    int    (*tx_want)(void *sess);
    /* Largest rx() step a reply can start with (0: small, a few KB); e.g. TLS records. */
    uint32_t rx_step_max;
};

/* Idle-time work of the VLESS plug-in: one X25519 key pair (and REALITY key) ahead for the server
 * used last, so a new connection needs one scalar multiplication instead of three. 1: did work. */
int pc_vless_prepare(void);
/* The same for Trojan: key pairs X25519(eph, 9) for its ClientHellos (once one is configured). */
int pc_trojan_prepare(void);
/* Statistics: VLESS Vision connections whose upstream [0] / downstream [1] went direct (raw). */
extern uint32_t pc_vless_direct[2];
/* Trojan: the last failure (diagnostics); counters: handshakes, chains verified, chains from the cache. */
extern const char *pc_trojan_error;
extern uint32_t pc_trojan_stats[3];
extern uint32_t pc_trojan_cycles[2];  /* Last chain check, last CertificateVerify (platform cycles). */

static inline void pc_sess_fini(const pc_proto_t *p, void *sess) { if (p && p->fini && sess) p->fini(sess); }

#define PC_UDP_OVERHEAD    (64 + 260)     /* Max bytes udp_encode() adds (header, address, tag). */
#define PC_UDP_STREAM_MAX  8192

/* Parse a SOCKS5 address at p (len bytes available): returns its length or -1. */
long pc_target_decode(const uint8_t *p, size_t len, pc_target_t *t);

/* Registry of compiled-in protocols. */
const pc_proto_t *pc_proto_find(const char *type);
const char *pc_proto_list(void);   /* "ss, vmess, ..." for messages. */

/* Platform hooks (provided by the front end). */
void pc_random(uint8_t *buf, size_t len);
void *pc_alloc(size_t size);
void pc_free(void *p);
/* UNIX time in seconds, 0 while unknown (protocols with timestamps refuse to start). */
int64_t pc_time(void);
/* Prefer the FPGA engine when present (set by the front end). */
extern int pc_prefer_hw;

#endif
