#!/bin/sh
# Buildroot post-build hook ($1 = target directory).
set -e
TARGET_DIR="$1"

# The router does not run a DNS server (LAN clients get public/ISP resolvers through DHCP).
rm -f "${TARGET_DIR}/etc/init.d/S80dnsmasq" "${TARGET_DIR}/etc/dnsmasq.conf"

chmod 0755 "${TARGET_DIR}/etc/init.d/S45router" "${TARGET_DIR}/etc/init.d/S99selftest" \
           "${TARGET_DIR}/etc/udhcpc.script" \
           "${TARGET_DIR}/usr/sbin/router-led" "${TARGET_DIR}/usr/sbin/router-status"

# Unused in a RAM-only router image.
rm -rf "${TARGET_DIR}/usr/share/udhcpc" "${TARGET_DIR}/usr/lib/os-release.d" \
       "${TARGET_DIR}/usr/share/man" "${TARGET_DIR}/usr/share/doc"
