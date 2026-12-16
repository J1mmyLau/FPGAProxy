/*
 * proxy-core: portable crypto primitives (C99, no OS dependency).
 * ChaCha20 / Poly1305 / ChaCha20-Poly1305 (RFC 8439), MD5, SHA-1, HMAC-SHA1, HKDF-SHA1 (pc_crypto.c);
 * AES, AES-GCM (pc_aes.c); SHA-256, HMAC/HKDF-SHA256, BLAKE3, SHAKE128, CRC-32, FNV-1a, base64
 * (pc_hash.c).
 */
#ifndef PC_CRYPTO_H
#define PC_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* ChaCha20 ------------------------------------------------------------------------------------- */
void pc_chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                     const uint8_t *in, uint8_t *out, size_t len);

void pc_hchacha20(const uint8_t key[32], const uint8_t nonce[16], uint8_t out[32]);

/* Poly1305 ------------------------------------------------------------------------------------- */
typedef struct {
    uint32_t r[5], h[5], pad[4];
    uint8_t  buf[16];
    size_t   leftover;
} pc_poly1305_t;

void pc_poly1305_init(pc_poly1305_t *st, const uint8_t key[32]);
void pc_poly1305_update(pc_poly1305_t *st, const uint8_t *m, size_t len);
void pc_poly1305_final(pc_poly1305_t *st, uint8_t mac[16]);

/* ChaCha20-Poly1305 AEAD (software) ------------------------------------------------------------ */
void pc_chachapoly_seal(const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t *ad, size_t adlen, const uint8_t *in, size_t len,
                        uint8_t *out, uint8_t tag[16]);
/* Returns 0 when the tag is valid (out written), -1 otherwise. */
int  pc_chachapoly_open(const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t *ad, size_t adlen, const uint8_t *in, size_t len,
                        const uint8_t tag[16], uint8_t *out);

/* Hashes / KDFs -------------------------------------------------------------------------------- */
void pc_md5(const uint8_t *m, size_t len, uint8_t out[16]);

typedef struct { uint32_t h[5]; uint64_t len; uint8_t buf[64]; size_t n; } pc_sha1_t;
void pc_sha1_init(pc_sha1_t *c);
void pc_sha1_update(pc_sha1_t *c, const uint8_t *m, size_t len);
void pc_sha1_final(pc_sha1_t *c, uint8_t out[20]);
void pc_sha1(const uint8_t *m, size_t len, uint8_t out[20]);
void pc_hmac_sha1(const uint8_t *key, size_t klen, const uint8_t *m, size_t len, uint8_t out[20]);
void pc_hkdf_sha1(const uint8_t *salt, size_t slen, const uint8_t *ikm, size_t ilen,
                  const uint8_t *info, size_t infolen, uint8_t *okm, size_t olen);

/* OpenSSL EVP_BytesToKey(MD5, no salt, 1 round): Shadowsocks password -> master key. */
void pc_evp_bytes_to_key(const char *password, uint8_t *key, size_t klen);

/* Constant-time compare (0 if equal). */
int pc_memneq(const uint8_t *a, const uint8_t *b, size_t n);

/* SHA-256 -------------------------------------------------------------------------------------- */
typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n; } pc_sha256_t;
void pc_sha256_init(pc_sha256_t *c);
void pc_sha256_update(pc_sha256_t *c, const uint8_t *m, size_t len);
void pc_sha256_final(pc_sha256_t *c, uint8_t out[32]);
void pc_sha256(const uint8_t *m, size_t len, uint8_t out[32]);
void pc_sha224_init(pc_sha256_t *c);          /* SHA-224: the first 28 bytes of pc_sha256_final(). */

/* RSA signature verification (public key n, e as big-endian bytes; moduli up to 4096 bits): 0 when
 * `sig` is a valid RSASSA-PKCS1-v1_5 / RSASSA-PSS (MGF1, salt length = hash length) signature of the
 * hl-byte digest (hl: 32 SHA-256, 48 SHA-384, 64 SHA-512). */
int pc_rsa_verify_pkcs1(const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen, int hl,
                        const uint8_t *digest, const uint8_t *sig, size_t slen);
int pc_rsa_verify_pss(const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen, int hl,
                      const uint8_t *digest, const uint8_t *sig, size_t slen);
/* Big numbers as 32-bit limbs, little-endian; n odd with its top limb nonzero, k <= 128.
 * pc_bn_mod: r (k limbs) = x (xl <= 258 limbs) mod n. pc_rsa_modexp_sw: out = x^e mod n (x < n).
 * pc_rsa_hw: platform engine for x^e mod n (NULL, or <0 returned: software). */
void pc_bn_mod(uint32_t *r, const uint32_t *x, int xl, const uint32_t *n, int k);
void pc_rsa_modexp_sw(const uint32_t *n, int k, const uint32_t *x, uint64_t e, uint32_t *out);
extern int (*pc_rsa_hw)(const uint32_t *n, int k, const uint32_t *x, uint32_t e, uint32_t *out);
/* Platform accelerator for the compression function (NULL: software): h <- h + rounds(h, block). */
extern void (*pc_sha256_block_hw)(uint32_t h[8], const uint8_t block[64]);
void pc_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *m, size_t len, uint8_t out[32]);
void pc_hkdf_sha256(const uint8_t *salt, size_t slen, const uint8_t *ikm, size_t ilen,
                    const uint8_t *info, size_t infolen, uint8_t *okm, size_t olen);

/* SHA-512 / HMAC-SHA512 ------------------------------------------------------------------------ */
typedef struct { uint64_t h[8]; uint64_t len; uint8_t buf[128]; size_t n; } pc_sha512_t;
void pc_sha512_init(pc_sha512_t *c);
void pc_sha512_update(pc_sha512_t *c, const uint8_t *m, size_t len);
void pc_sha512_final(pc_sha512_t *c, uint8_t out[64]);
void pc_sha384_init(pc_sha512_t *c);          /* SHA-384: the first 48 bytes of pc_sha512_final(). */
void pc_hmac_sha512(const uint8_t *key, size_t klen, const uint8_t *m, size_t len, uint8_t out[64]);

/* X25519 (RFC 7748) ---------------------------------------------------------------------------- */
void pc_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
/* Platform accelerator (NULL: none): 0 when it computed the result, else the software ladder runs. */
extern int (*pc_x25519_hw)(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
/* The accelerator without waiting (NULL: none). start(): 0 when started, else busy. poll(): 1 with
 * the result, 0 while running, -1 if nothing was started. A pc_x25519() meanwhile finishes the
 * running one first (its result kept for poll()). */
extern int (*pc_x25519_start)(const uint8_t scalar[32], const uint8_t point[32]);
extern int (*pc_x25519_poll)(uint8_t out[32]);
void pc_x25519_base(uint8_t out[32], const uint8_t scalar[32]);

/* BLAKE3 (inputs <= 1024 bytes, outputs <= 32 bytes) -------------------------------------------- */
void pc_blake3(const uint8_t *in, size_t len, uint8_t out[32]);
void pc_blake3_derive_key(const char *context, const uint8_t *material, size_t mlen,
                          uint8_t *out, size_t olen);

/* SHAKE128 (XOF) ------------------------------------------------------------------------------- */
typedef struct { uint64_t st[25]; size_t pos; } pc_shake128_t;
void pc_shake128_init(pc_shake128_t *s, const uint8_t *seed, size_t len);
void pc_shake128_read(pc_shake128_t *s, uint8_t *out, size_t len);

/* AES (encryption) / AES-GCM (96-bit nonce, 16-byte tag) ---------------------------------------- */
typedef struct { uint32_t rk[60]; int nr; } pc_aes_t;
int  pc_aes_init(pc_aes_t *a, const uint8_t *key, size_t klen);     /* 16, 24 or 32 bytes. */
void pc_aes_encrypt(const pc_aes_t *a, const uint8_t in[16], uint8_t out[16]);
void pc_aes_decrypt(const pc_aes_t *a, const uint8_t in[16], uint8_t out[16]);
void pc_aes_gcm_seal(const uint8_t *key, size_t klen, const uint8_t nonce[12],
                     const uint8_t *ad, size_t adlen, const uint8_t *in, size_t len,
                     uint8_t *out, uint8_t tag[16]);
int  pc_aes_gcm_open(const uint8_t *key, size_t klen, const uint8_t nonce[12],
                     const uint8_t *ad, size_t adlen, const uint8_t *in, size_t len,
                     const uint8_t tag[16], uint8_t *out);

/* Checksums / encodings ------------------------------------------------------------------------ */
uint32_t pc_crc32(const uint8_t *p, size_t len);
uint32_t pc_fnv1a32(const uint8_t *p, size_t len);
size_t   pc_base64_encode(const uint8_t *in, size_t len, char *out);    /* out: 4*ceil(len/3)+1 */
long     pc_base64_decode(const char *in, uint8_t *out, size_t cap);    /* -1 on error. */
int      pc_uuid_parse(const char *s, uint8_t out[16]);

#endif
