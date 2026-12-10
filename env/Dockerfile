# Builder image for the Colorlight i9plus Linux SoC.
#
# Everything except Vivado lives in here: LiteX (Python), the RISC-V bare-metal toolchain (BIOS,
# OpenSBI, flash loader), Verilator (SoC simulation), sbt/JDK (VexiiRiscv netlist generation from
# SpinalHDL) and the Buildroot host requirements (kernel + rootfs). Vivado is used from the host.

FROM debian:trixie-slim

ARG APT_MIRROR=mirrors.zju.edu.cn
ARG SBT_VERSION=1.10.11

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

RUN if [ -n "${APT_MIRROR}" ]; then \
        sed -i "s|deb.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list.d/debian.sources; \
    fi && \
    apt-get update && apt-get install -y --no-install-recommends \
        build-essential g++ make cmake git ca-certificates curl wget file cpio rsync bc unzip \
        xz-utils bzip2 zstd lz4 patch perl python3 python3-venv python3-pip python3-dev \
        python3-setuptools meson ninja-build pkg-config \
        verilator libevent-dev libjson-c-dev zlib1g-dev \
        gcc-riscv64-unknown-elf binutils-riscv64-unknown-elf picolibc-riscv64-unknown-elf \
        device-tree-compiler u-boot-tools \
        openjdk-21-jdk-headless \
        libncurses-dev libssl-dev flex bison gawk texinfo help2man \
        squashfs-tools mtd-utils \
        less vim-tiny procps sudo && \
    rm -rf /var/lib/apt/lists/*

# sbt launcher (the project-pinned sbt version is fetched by the launcher itself).
RUN curl -fsSL "https://github.com/sbt/sbt/releases/download/v${SBT_VERSION}/sbt-${SBT_VERSION}.tgz" \
        | tar -xz -C /opt && ln -s /opt/sbt/bin/sbt /usr/local/bin/sbt

# Containers run with the caller's (LDAP) uid: let the entrypoint add it to /etc/passwd so that
# tools relying on getpwuid() (git, ssh, Java's user.home) behave.
RUN chmod 666 /etc/passwd /etc/group
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["bash"]
