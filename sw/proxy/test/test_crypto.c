/* Host test of proxy-core crypto against published test vectors. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "../core/pc_crypto.h"

static int fails;

static void unhex(const char *h, uint8_t *out, size_t *len) {
    size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); out[i] = (uint8_t)v; }
    if (len) *len = n;
}

static void check(const char *name, const uint8_t *got, const char *exp_hex) {
    uint8_t exp[1024]; size_t n;
    unhex(exp_hex, exp, &n);
    int ok = memcmp(got, exp, n) == 0;
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) fails++;
}

int main(int argc, char **argv) {
    uint8_t out[512], tag[16], key[32], nonce[12], aad[16], buf[512];
    size_t n, alen;

    /* RFC 8439 2.5.2 Poly1305. */
    pc_poly1305_t st;
    unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key, NULL);
    pc_poly1305_init(&st, key);
    pc_poly1305_update(&st, (const uint8_t *)"Cryptographic Forum Research Group", 34);
    pc_poly1305_final(&st, tag);
    check("poly1305 rfc8439", tag, "a8061dc1305136c6c22b8baf0c0127a9");

    /* RFC 8439 2.8.2 AEAD. */
    const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
                     "for the future, sunscreen would be it.";
    for (int i = 0; i < 32; i++) key[i] = 0x80 + i;
    unhex("070000004041424344454647", nonce, NULL);
    unhex("50515253c0c1c2c3c4c5c6c7", aad, &alen);
    pc_chachapoly_seal(key, nonce, aad, alen, (const uint8_t *)pt, strlen(pt), out, tag);
    check("aead rfc8439 ct", out, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6");
    check("aead rfc8439 tag", tag, "1ae10b594f09e26a7e902ecbd0600691");
    int r = pc_chachapoly_open(key, nonce, aad, alen, out, strlen(pt), tag, buf);
    printf("%s aead rfc8439 open\n", (r == 0 && !memcmp(buf, pt, strlen(pt))) ? "PASS" : "FAIL");
    if (r || memcmp(buf, pt, strlen(pt))) fails++;
    tag[0] ^= 1;
    r = pc_chachapoly_open(key, nonce, aad, alen, out, strlen(pt), tag, buf);
    printf("%s aead rejects bad tag\n", r ? "PASS" : "FAIL"); if (!r) fails++;

    /* Hashes / KDF. */
    pc_md5((const uint8_t *)"abc", 3, out);   check("md5 abc", out, "900150983cd24fb0d6963f7d28e17f72");
    pc_sha1((const uint8_t *)"abc", 3, out);  check("sha1 abc", out, "a9993e364706816aba3e25717850c26c9cd0d89d");
    pc_sha1((const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, out);
    check("sha1 448-bit", out, "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    {   /* RFC 5869 test case 4 (HKDF-SHA1). */
        uint8_t ikm[11], salt[13], info[10];
        memset(ikm, 0x0b, 11);
        for (int i = 0; i < 13; i++) salt[i] = i;
        for (int i = 0; i < 10; i++) info[i] = 0xf0 + i;
        pc_hkdf_sha1(salt, 13, ikm, 11, info, 10, out, 42);
        check("hkdf-sha1 rfc5869 tc4", out,
              "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896");
    }

    /* AES / AES-GCM: FIPS-197 C.1/C.3, then vectors from Python's cryptography (AESGCM). */
    {
        pc_aes_t a;
        for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
        unhex("00112233445566778899aabbccddeeff", buf, NULL);
        pc_aes_init(&a, key, 16); pc_aes_encrypt(&a, buf, out); check("aes-128 fips197", out, "69c4e0d86a7b0430d8cdb78070b4c55a");
        pc_aes_init(&a, key, 32); pc_aes_encrypt(&a, buf, out); check("aes-256 fips197", out, "8ea2b7ca516745bfeafc49904b496089");
        pc_aes_decrypt(&a, out, out); check("aes-256 decrypt", out, "00112233445566778899aabbccddeeff");
        pc_aes_init(&a, key, 16); pc_aes_encrypt(&a, buf, out); pc_aes_decrypt(&a, out, out);
        check("aes-128 decrypt", out, "00112233445566778899aabbccddeeff");
        /* draft-irtf-cfrg-xchacha 2.2.1 */
        uint8_t hn[16];
        unhex("000000090000004a0000000031415927", hn, NULL);
        pc_hchacha20(key, hn, out);
        check("hchacha20", out, "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");
        uint8_t pt[77], gn[12];
        for (int i = 0; i < 77; i++) pt[i] = (uint8_t)(i * 7 + 3);
        for (int i = 0; i < 12; i++) gn[i] = (uint8_t)(100 + i);
        const char *exp[2] = {
            "19685fbdc42495cea07c1e40d1944e8043f2f9771d3f40fe5fdd08577b3c222f5916a3dc741e2a85917a0e76babc014b88c77c1bf2703cac481c98fd6b30d0dca750c3d573517f7edca537c225b7d6d5cc7189bccc0753983d104b6a80",
            "4b11cf7e66cf7baa052016b88d3b0f9131b8878204fa6ed60c6315883c6d70947703b138b3149610e6d1510fca7c8f834801f98f4f3c3cac71633576482f1036cb460ad609add6f1706de45306dbbbf9d69e785886dc51314d44e1bd35",
        };
        for (int v = 0; v < 2; v++) {
            size_t kl = v ? 32 : 16;
            uint8_t ct[77 + 16];
            pc_aes_gcm_seal(key, kl, gn, (const uint8_t *)"vmess-aad-xyz", 13, pt, 77, ct, ct + 77);
            check(v ? "aes-256-gcm seal" : "aes-128-gcm seal", ct, exp[v]);
            int ok = pc_aes_gcm_open(key, kl, gn, (const uint8_t *)"vmess-aad-xyz", 13, ct, 77, ct + 77, buf) == 0
                     && !memcmp(buf, pt, 77);
            ct[5] ^= 1;
            ok = ok && pc_aes_gcm_open(key, kl, gn, (const uint8_t *)"vmess-aad-xyz", 13, ct, 77, ct + 77, buf) != 0;
            printf("%s aes-gcm open + rejects tamper (%zu)\n", ok ? "PASS" : "FAIL", kl * 8); if (!ok) fails++;
        }
        pc_aes_gcm_seal(key, 16, gn, NULL, 0, NULL, 0, NULL, tag);
        check("aes-128-gcm empty", tag, "6582ac05e04711a826bdfe2e144440ab");
    }

    /* SHA-256 family, BLAKE3, SHAKE128, CRC-32 / FNV-1a / base64 / UUID. */
    {
        static uint8_t big[1280];
        pc_sha256((const uint8_t *)"abc", 3, out);
        check("sha256 abc", out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        for (int i = 0; i < 1280; i++) big[i] = (uint8_t)i;
        pc_sha256_t sc; pc_sha256_init(&sc);
        for (int i = 0; i < 1280; i += 97) pc_sha256_update(&sc, big + i, (size_t)(1280 - i < 97 ? 1280 - i : 97));
        pc_sha256_final(&sc, out);
        check("sha256 1280 B streamed", out, "d414b085826eb06778483ba35564dc849e643359f69ed9747878ba6e54985bed");
        pc_hmac_sha256((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, out);
        check("hmac-sha256 rfc4231 tc2", out, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        uint8_t ikm[22], salt[13], info[10];
        memset(ikm, 0x0b, 22);
        for (int i = 0; i < 13; i++) salt[i] = (uint8_t)i;
        for (int i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
        pc_hkdf_sha256(salt, 13, ikm, 22, info, 10, out, 42);
        check("hkdf-sha256 rfc5869 tc1", out, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
        pc_blake3(NULL, 0, out);
        check("blake3 empty", out, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
        for (int i = 0; i < 1004; i++) big[i] = (uint8_t)(i % 251);
        pc_blake3(big, 1004, out);
        check("blake3 1004 B", out, "6f8dba6dd79ba5e15622e9b137a66e2a1c2359d33d25f06895cbca15e528f6f6");
        for (int i = 0; i < 64; i++) big[i] = (uint8_t)i;
        pc_blake3_derive_key("shadowsocks 2022 session subkey", big, 64, out, 32);
        check("blake3 derive_key 32", out, "374fca03e4dae7f998fd7e59c1edfcc8e3197f4db1c19ca1671be3b66a92ddda");
        pc_blake3_derive_key("shadowsocks 2022 session subkey", big, 32, out, 16);
        check("blake3 derive_key 16", out, "bc32fb8d5205f7b84f9691dfb9f04ff3");
        pc_shake128_t sh; pc_shake128_init(&sh, big, 16);
        for (int i = 0; i < 400; i += 3) pc_shake128_read(&sh, big + 100 + i, (size_t)(400 - i < 3 ? 400 - i : 3));
        check("shake128 400 B", big + 100, "98481946de85c670a7a84432ab4091a81ec7a3126d0f60d33a589bd82714fbcf239f3a1a2926f1951544f80c6d3e94eb6b57916a06f811bc2a3068cb86a492a62163e6fd78bc41220b4a2e2820f1f00e56e74dbcf1a8f8388d7baaaf2c1be63a668837747a65d48b9da6cddc53193b6d9ae9d392a1cb58592451ab0e4b4ef00fce414938a195ec45bbf309bebfc964232c397e92fec91f9ab5e9d6acc9aeecab05561835370b43c9da5e2a1918f46a78c204d6e673ac9f689296b8f93f54fb816a934d1175a56d8a1327ff8028134df303cce5c366e8498d1442b6f34dcb59b766860087505e9102d0172ba8070f37197e6a27ed2645235634c43264793b13796160e66d965d63183648254fb9b617e9166e8aea790fadd640d8c138abec8d9c6ddc9adb9852e14ee862298225a5983dd28e7e18a1ca86fde3d431618b8a9c6aeb9d095b084123ff3fdfdf9931c767ad93d37612ada2655f8d1de240e5788b98c61686fe6961c5ee70417bf13bd96c5d1f5ebbf99d16123815ce961f73acf9f1071e93eb742e6ca35f749e3e85ed2501");
        int ok = pc_crc32((const uint8_t *)"123456789", 9) == 0xcbf43926u && pc_fnv1a32((const uint8_t *)"a", 1) == 0xe40c292cu;
        char b64[64]; uint8_t raw[32];
        pc_base64_encode((const uint8_t *)"user:pa", 7, b64);
        ok = ok && !strcmp(b64, "dXNlcjpwYQ==") && pc_base64_decode("dXNlcjpwYQ==", raw, sizeof(raw)) == 7 && !memcmp(raw, "user:pa", 7)
             && pc_base64_decode("dXNlcjpwYQ", raw, sizeof(raw)) == 7;
        ok = ok && pc_uuid_parse("b831381d-6324-4d53-ad4f-8cda48b30811", raw) == 0 && raw[0] == 0xb8 && raw[15] == 0x11
             && pc_uuid_parse("b831381d-6324-4d53-ad4f-8cda48b3081", raw) < 0;
        printf("%s crc32 / fnv1a / base64 / uuid\n", ok ? "PASS" : "FAIL"); if (!ok) fails++;
    }

    /* SHA-512 / HMAC-SHA512 / X25519 (RFC 7748, and vectors from Python's cryptography). */
    {
        static uint8_t big[1280];
        uint8_t k[32], u[32], o[64];
        pc_sha512_t c5;
        pc_sha512_init(&c5); pc_sha512_update(&c5, (const uint8_t *)"abc", 3); pc_sha512_final(&c5, o);
        check("sha512 abc", o, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
        for (int i = 0; i < 1280; i++) big[i] = (uint8_t)i;
        pc_sha512_init(&c5);
        for (int i = 0; i < 1280; i += 131) pc_sha512_update(&c5, big + i, (size_t)(1280 - i < 131 ? 1280 - i : 131));
        pc_sha512_final(&c5, o);
        check("sha512 1280 B streamed", o, "c93f55ccf2fa8c82699ff9b58afe3591242b135d908a6d865e17e38adb41c21d1d5359e51273036373d54d20b5659cc87e6e7b381ff027d33f971416cc590f90");
        pc_hmac_sha512((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, o);
        check("hmac-sha512 rfc4231 tc2", o, "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");
        unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", k, NULL);
        unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", u, NULL);
        pc_x25519(o, k, u); check("x25519 rfc7748 tc1", o, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        unhex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", k, NULL);
        unhex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", u, NULL);
        pc_x25519(o, k, u); check("x25519 rfc7748 tc2", o, "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
        static const char *vec[4][4] = {
            {"9f41bd5bcbb0f1d7bda6ec8707d777c6f13fa60de6281c5f78de3f618b1a923f", "03bb3768472eeadec46328c3cc12239e9e71202100f8df0135c637f5fb2adf2a",
             "0d65e8fa9fc402f6b1067bbfa7011ea6a118b83b0f798db83914d4555ef8bb26", "565e46af3754baa5d1d5d535a20ae5972da892aa81d8f9d0694810d0d5913861"},
            {"4a50f6328ae0ada0342ef0f7b032f7f7e4624c055c6a2aef254310544dd19a96", "0098adb556104f5ad14e7bb2502f7b78b42d0e41f9f005f3bf5bd867048cc96b",
             "dde763229df139f4230673adb5b6f74a0b05e847f3e210353406b4d7a5677875", "867362d72a305b6c95e04ee75a1b897f08738d1885c789b3a809977c21e2e854"},
            {"5d6094d702730bb52e9ff4f4321ec13eedd1f17658835ae48640c6761b96bfc7", "cc5edc4b096ef2fa173557839c5ceb255746ecb38b174faf514e2dcc14a026b8",
             "40a025675d3d4721e355f342a085d2d3f366616b980e28740611cd5390222e6d", "f4543859f032a91b8dadd2efae5119229656e0e7ef83c5788c44adb57436cd17"},
            {"b04fff7b29b80c14fc9988ec67083cbd9858d34074a66b250efaeaa308cd7e55", "d63521fbbb90f321a1e5c9691b2b6f5f260fd86b4b2474ecff9eda2bf98574f5",
             "57770887f106a906a731547fdbe4be3e19a725d91ce2e9b0c9acae8f7870ec5d", "824dc4c5e9ea326df7c82d7dd95e84b05e8aa30796563c0c267ac35d02bbc37c"},
        };
        for (int v = 0; v < 4; v++) {
            uint8_t a[32], b[32], pa[32], pb[32], s1[32], s2[32];
            unhex(vec[v][0], a, NULL); unhex(vec[v][1], b, NULL);
            pc_x25519_base(pa, a); pc_x25519_base(pb, b);
            pc_x25519(s1, a, pb); pc_x25519(s2, b, pa);
            check("x25519 public key (python)", pa, vec[v][2]);
            check("x25519 shared secret (python)", s1, vec[v][3]);
            int ok = !memcmp(s1, s2, 32);
            printf("%s x25519 both sides agree\n", ok ? "PASS" : "FAIL"); if (!ok) fails++;
        }
    }

    /* Random vectors for the Python cross-check: print key nonce aadlen len ct tag. */
    if (argc > 1) {
        srand(42);
        for (int t = 0; t < 40; t++) {
            size_t len = (size_t)(rand() % 300), al = (size_t)(rand() % 3 == 0 ? rand() % 20 : 0);
            for (int i = 0; i < 32; i++) key[i] = rand();
            for (int i = 0; i < 12; i++) nonce[i] = rand();
            for (size_t i = 0; i < al; i++) aad[i % 16] = rand();
            for (size_t i = 0; i < len; i++) buf[i] = rand();
            if (al > 16) al = 16;
            pc_chachapoly_seal(key, nonce, aad, al, buf, len, out, tag);
            printf("V ");
            { for (int i = 0; i < 32; i++) printf("%02x", key[i]); } printf(" ");
            { for (int i = 0; i < 12; i++) printf("%02x", nonce[i]); } printf(" ");
            { for (size_t i = 0; i < al; i++) printf("%02x", aad[i]); } printf(" ");
            { for (size_t i = 0; i < len; i++) printf("%02x", buf[i]); } printf(" ");
            { for (size_t i = 0; i < len; i++) printf("%02x", out[i]); } printf(" ");
            { for (int i = 0; i < 16; i++) printf("%02x", tag[i]); } printf("\n");
        }
    }
    (void)n;
    printf("RESULT: %s\n", fails ? "FAIL" : "ALL PASS");
    return fails != 0;
}
