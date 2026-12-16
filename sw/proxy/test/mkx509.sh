#!/bin/sh
# Test vectors of test_x509.c (and the certificates of the Trojan end-to-end tests), made by OpenSSL:
#   mkx509.sh <dir>
# RSA keys of 2048 / 3072 / 4096 bits with PKCS#1 v1.5 and PSS signatures of a message; a chain
# root (RSA-4096 CA) <- intermediate (RSA-2048 CA) <- leaf (RSA-2048: trojan.test, *.wild.test,
# 10.1.2.3), and the bad cases. The validity starts now (the test takes its time from the leaf).
set -e
D="$1"; mkdir -p "$D"; cd "$D"
O=openssl
hex2bin() { python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read().split("=")[-1].strip()))'; }
der() { $O x509 -in "$1.pem" -outform DER -out "$1.der"; }
printf 'proxy-core RSA test message\n' > msg
for b in 2048 3072 4096; do
    $O genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:$b -out rsa$b.key 2>/dev/null
    $O rsa -in rsa$b.key -noout -modulus | hex2bin > rsa$b.n
    printf '\001\000\001' > rsa$b.e
    for h in 256 384 512; do
        $O dgst -sha$h -sign rsa$b.key -out sig-pkcs1-$h-$b msg
        $O dgst -sha$h -sign rsa$b.key -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -out sig-pss-$h-$b msg
    done
done
printf 'basicConstraints=critical,CA:true\n' > ca.ext
printf 'basicConstraints=critical,CA:false\n' > noca.ext
printf 'basicConstraints=CA:false\nsubjectAltName=DNS:trojan.test,DNS:*.wild.test,IP:10.1.2.3\n' > leaf.ext
$O req -x509 -newkey rsa:4096 -nodes -keyout root.key -out root.pem -days 3650 -sha256 \
    -subj "/O=proxy-core test/CN=Test Root" -addext basicConstraints=critical,CA:true 2>/dev/null
$O req -newkey rsa:2048 -nodes -keyout int.key -out int.csr -subj "/O=proxy-core test/CN=Test Intermediate" 2>/dev/null
$O x509 -req -in int.csr -CA root.pem -CAkey root.key -set_serial 2 -days 3650 -sha256 -extfile ca.ext -out int.pem 2>/dev/null
$O req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=trojan.test" 2>/dev/null
$O x509 -req -in leaf.csr -CA int.pem -CAkey int.key -set_serial 3 -days 3650 -sha384 -extfile leaf.ext -out leaf.pem 2>/dev/null
$O x509 -req -in leaf.csr -CA root.pem -CAkey root.key -set_serial 4 -days 3650 -sha512 -extfile leaf.ext -out direct.pem 2>/dev/null
$O x509 -req -in leaf.csr -CA int.pem -CAkey int.key -set_serial 5 -days 1 -sha256 -extfile leaf.ext -out expired.pem 2>/dev/null
$O x509 -req -in int.csr -CA root.pem -CAkey root.key -set_serial 6 -days 3650 -sha256 -extfile noca.ext -out noca-int.pem 2>/dev/null
$O req -x509 -newkey rsa:2048 -nodes -keyout other.key -out other-root.pem -days 3650 -sha256 \
    -subj "/O=proxy-core test/CN=Test Intermediate" -addext basicConstraints=critical,CA:true 2>/dev/null
for c in root int leaf direct expired noca-int other-root; do der $c; done
cp leaf.der noca-leaf.der
cat leaf.pem int.pem > chain.pem          # (Servers of the end-to-end tests.)
