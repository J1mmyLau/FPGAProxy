#!/bin/bash
# Host unit tests of proxy-core (run in the builder image): crypto vectors, protocol codecs,
# configuration parser, the independent Python decoder of a Shadowsocks stream, and RSA / X.509
# (Trojan's certificate checks) against vectors and certificates made by OpenSSL.
set -eu
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
W=$(mktemp -d); cd "$W"
CRYPTO="$SRC/core/pc_crypto.c $SRC/core/pc_aes.c $SRC/core/pc_hash.c $SRC/core/pc_x25519.c"
CORE="$SRC/core/pc_crypto.c $SRC/core/pc_aes.c $SRC/core/pc_hash.c $SRC/core/pc_aead.c $SRC/core/proto_ss.c \
      $SRC/core/proto_vmess.c $SRC/core/proto_vless.c $SRC/core/proto_socks.c $SRC/core/pc_registry.c $SRC/core/pc_config.c \
      $SRC/core/pc_ruledb.c $SRC/core/pc_x25519.c $SRC/core/proto_trojan.c $SRC/core/pc_x509.c $SRC/core/pc_rsa.c \
      $SRC/core/pc_roots.c"
mkdir -p gen; printf '#define PC_AEAD_REG_KEY0 0\n#define PC_AEAD_REG_NONCE0 8\n#define PC_AEAD_REG_CTR 11\n#define PC_AEAD_REG_OFFSET 12\n#define PC_AEAD_REG_LENGTH 13\n#define PC_AEAD_REG_CONTROL 14\n#define PC_AEAD_REG_STATUS 15\n#define PC_AEAD_REG_TAG0 16\n' > gen/pc_hw_regs.h
CF="-O2 -g -Wall -Wextra -Wno-unused-parameter -fsanitize=address,undefined -I$SRC/core -Igen"
rc=0
export ASAN_OPTIONS=detect_leaks=0
gcc $CF -o test_crypto "$SRC/test/test_crypto.c" $CRYPTO || { echo "FAIL build test_crypto"; exit 1; }
for t in test_proto test_config; do
    gcc $CF -o $t "$SRC/test/$t.c" $CORE || { echo "FAIL build $t"; exit 1; }
done
gcc $CF -o test_vision "$SRC/test/test_vision.c" $(echo $CORE | tr ' ' '\n' | grep -v proto_vless.c) \
    || { echo "FAIL build test_vision"; exit 1; }
gcc $CF -o test_x509 "$SRC/test/test_x509.c" $CORE || { echo "FAIL build test_x509"; exit 1; }
gcc $CF -o test_bn "$SRC/test/test_bn.c" $CRYPTO $SRC/core/pc_rsa.c || { echo "FAIL build test_bn"; exit 1; }
./test_crypto | grep -v "^V " || rc=1
./test_proto ss_wire.bin || rc=1
python3 "$SRC/test/ss_check.py" ss_wire.bin ss_plain.bin || rc=1
python3 "$SRC/../../scripts/mkruledb.py" -o ruledb.bin --geoip test="$SRC/test/ruledb/test_cidr.txt" \
    --geosite sites="$SRC/test/ruledb/sites.txt" --set ads="$SRC/test/ruledb/ads.yaml" > /dev/null || rc=1
RULEDB=ruledb.bin ./test_config || rc=1
./test_vision || rc=1
sh "$SRC/test/mkx509.sh" x509 > /dev/null && ./test_x509 x509 || rc=1
./test_bn || rc=1
exit $rc
