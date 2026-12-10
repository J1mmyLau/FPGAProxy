# 第三方组件

本仓库自己的代码以 MIT 许可发布（`LICENSE`）。以下部分来自第三方，保留各自的许可：

| 路径 | 来源 | 许可 |
|---|---|---|
| `sw/baremetal/lwip-patches/*.patch` | 对 [lwIP](https://savannah.nongnu.org/projects/lwip/) 2.2.1 的修改（补丁上下文含 lwIP 原代码） | BSD-3-Clause |
| `sim/spinor_model.py` | [LiteX](https://github.com/enjoy-digital/litex)（Florent Kermarrec） | BSD-2-Clause |

构建时由 `make deps`（`env/setup-deps.sh`）按 `env/deps.lock` 拉取、不包含在本仓库中的依赖：
LiteX 及其内核（LiteDRAM、LiteEth、LiteSPI …，BSD-2-Clause）、Migen（BSD-2-Clause）、
VexiiRiscv / VexRiscv（MIT）、picolibc（BSD 系）、lwIP（BSD-3-Clause）、Buildroot（GPL-2.0，仅 Linux 版用）。
端到端测试镜像（`env/test/Dockerfile`）下载 shadowsocks-rust（MIT）与 sing-box（GPL-3.0）的发布版二进制，只用于测试。

密码算法按公开规范（RFC 8439、FIPS-197、NIST SP 800-38D、BLAKE3、FIPS-202、RFC 7748 …）独立实现，
并对照公开测试向量验证。
