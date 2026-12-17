# FPGAProxy 设计白皮书

**一块 XC7A50T 小板上的硬件加速透明代理路由器：LiteX SoC + VexiiRiscv + 裸机 lwIP**

版本：2026-12-12（第 10 章是 12-11 版之后的改动） · 适用代码：本仓库 `main` 分支

---

## 摘要

FPGAProxy 把 Colorlight i9plus v6.1 这块 LED 接收卡改造成一台 **类 mihomo 的透明代理路由器**。这块板子的资源是 XC7A50T FPGA、8 MB SDR SDRAM、两个千兆 RGMII 网口和 16 MB SPI Flash。LAN 侧设备的全部 IPv4 流量都经过它：

- TCP、UDP 按域名 / IP 规则分流，可以走 Shadowsocks（AEAD / 2022）、VMess、SOCKS5、HTTP 代理，也可以直连或拒绝；
- DNS 被劫持并中继；
- ping 和其他 IP 协议走 NAT。

设计的核心是 **"CPU 只处理协议头和决策，载荷交给 FPGA 搬运和加解密"**：

- **以太网 DMA**：零拷贝收包，硬件校验和，分散聚集发包。
- **AEAD 加密引擎**：ChaCha20-Poly1305 和 AES-GCM 两个，源 / 目的地址任意对齐，可以直接分散读 lwIP 的 pbuf 链。
- **DMA 拷贝引擎**：任意对齐的大块拷贝。
- **NAT 硬件快路径**：已建立的直连 TCP 连接在两个 MAC 之间由硬件直接改写转发，完全不经过 CPU。

软件是单核裸机固件：打过补丁的 lwIP 2.2.1，加一个可移植的代理核心库 proxy-core。整套系统跑在 8 MB 内存里，仿真实测可同时承载 2000 条代理连接。

| 指标 | 数值 | 来源 |
|---|---|---|
| CPU 主频 | 100 MHz 正式版（Flash），107.5 MHz 候选（VexiiRiscv RV32IMC） | 真板 |
| Shadowsocks 代理吞吐 | 下载 256–296、上传 328–353 Mbit/s（107.5 MHz） | 真板，局域网 |
| VMess 代理吞吐 | 约 180–200 Mbit/s（100 MHz 换算） | 周期精确仿真 |
| 直连 NAT（硬件快路径） | 544–670 Mbit/s（测试链路含 Wi-Fi） | 真板 |
| 并发代理连接 | 2000 条同时在线、0 失败 | 仿真 |
| X25519 标量乘 | 2.8 ms（硬件引擎；软件 65 ms） | 真板 |
| FPGA 资源（100 MHz 正式版） | LUT 85.5%、FF 34.8%、BRAM 98%、DSP 62.5% | Vivado |

（第 1–9 章写于 2026-12-11，当时代理吞吐约 100–110 Mbit/s；之后的改动见第 10 章。）

---

## 1. 目标与约束

### 1.1 设计目标

1. **透明**：客户端不需要任何配置，DHCP 拿到地址就进了代理。
2. **规则分流**：沿用 mihomo 语义的第一条命中，支持域名 / IP / GEOIP / GEOSITE / RULE-SET，大规则集放在 Flash 里。
3. **协议可插拔**：协议实现成不做 I/O 的编解码器，同一份代码可以跑在裸机固件、Linux 守护进程和主机单元测试里。
4. **运行时可管理**：提供 mihomo REST API 的子集，改了配置立即用于新连接，并持久化到 Flash。
5. **尽量把千兆口用起来**：用硬件分担数据面，让 CPU 预算花在协议处理上。

### 1.2 硬件约束

| 资源 | 规格 | 对设计的影响 |
|---|---|---|
| FPGA | XC7A50T-1（32,600 LUT / 65,200 FF / 75 BRAM36 / 120 DSP） | 逻辑预算有限，加速器必须小而专；-1 速度等级下 VexiiRiscv 主频上限约 112 MHz |
| 内存 | 8 MB M12L64322A，32 位 SDR SDRAM，**DQM 接地** | 不能按字节写，所有部分写必须在缓存 / RMW 前端合并；8 MB 放不下 Linux，于是走裸机路线 |
| 网口 | 2 × Broadcom B50612D，RGMII，共用 MDIO 和复位 | LiteEth 的 7 系列 RGMII PHY 只支持 1000 Mbps；PHY 自带 TX 时钟延时 |
| Flash | 16 MB SPI NOR | 同时存放比特流、固件、规则数据库和配置 |
| 调试 | 模块本身没有串口（只有扩展板上的 CH347），或者只接一根 FT2232H JTAG 线 | 控制台可以做到 JTAG 上（BSCANE2 JTAG UART） |

### 1.3 两条路线

仓库里保留了两种系统形态，**裸机路线是主线**：

| | 裸机代理路由（主线） | Linux 软路由（备选） |
|---|---|---|
| CPU | VexiiRiscv RV32IMC，M 模式，写回 L1 | VexRiscv-SMP RV32IMAC + MMU |
| 软件 | lwIP + proxy-core 固件，约 200 KB | Linux 6.12 + BusyBox + nftables + `proxyd` |
| 内存 | 约 7 MB 堆，TCP / UDP 共用 | 仿真实测 OOM（内核 3.1 MB + rootfs 2.8 MB 常驻） |
| 状态 | 真板运行 | 需要外接内存才能用 |

---

## 2. 系统总览

```
                 ┌────────────────────────────── XC7A50T @110 MHz ──────────────────────────────┐
  JTAG / CH347 ──┤ UART(JTAG)  Timer  CLINT  PLIC  LED  MDIO   SPI Flash 主控（映射内存 + 擦写）  │
                 │                                                                              │
                 │  VexiiRiscv RV32IMC ── L1 I$/D$ 16K 4路(写回) ── L2 64K ── AXI→LiteDRAM ─────┼── SDRAM 8 MB
                 │   BTB / GShare / RAS        │ 一致性 DMA 口（AXI4, 32 位, 64 B 突发）         │  (32-bit SDR,
                 │                             │                                                │   DQM 接地)
                 │      ┌──────────────────────┴──────── AXI 仲裁 ─────────────┐                 │
                 │   以太网 DMA ×2        ChaCha20-Poly1305   AES-GCM       DMA 拷贝引擎          │
                 │   (收: 零拷贝+校验和;  (一次性 AEAD,      (AES-128/256)  (任意对齐 memcpy)     │
                 │    发: 分散聚集+插校验和)  ←── 任意对齐 + 分散聚集描述符 (realign) ──→         │
                 │        │                                                                      │
                 │   NAT 快路径：512 项 TCP 流表，命中帧在两个 MAC 之间直接改写转发              │
                 │        │                                                                      │
                 │   LiteEth MAC ── RGMII PHY0 (LAN)          LiteEth MAC ── RGMII PHY1 (WAN)    │
                 └──────────────────────────────────────────────────────────────────────────────┘
```

**分工原则**

| 层 | 负责 | 实现 |
|---|---|---|
| 硬件数据面 | 搬运字节、算校验和、加解密、转发已建立的直连 TCP | FPGA 加速器，全部是 AXI 突发主设备，挂在 CPU 的一致性 DMA 口上，不需要刷缓存 |
| 软件控制面 | TCP/IP 协议栈、连接管理、协议头编解码、规则匹配、DNS / DHCP / NTP / 控制 API | 单核裸机固件 |
| 两者的接口 | 描述符和 CSR 寄存器 | CPU 只读写协议头和描述符，载荷从网卡缓冲经加密引擎到发送缓冲，全程不进 CPU 缓存 |

---

## 3. SoC 硬件设计

### 3.1 时钟

板载 25 MHz 晶振经 MMCM 生成三路时钟：

| 时钟 | 频率 | 用途 |
|---|---|---|
| `sys` | 110 MHz（默认 100 MHz） | 系统主时钟 |
| `sys_ps` | 同 `sys`，相移 | SDRAM 时钟；相位可在运行时动态步进（`S7MMCMPhaseStepper`），BIOS 开机扫一遍 360° 后停在有效窗口中心 |
| `idelay` | 200 MHz | IDELAYCTRL 参考 |

RGMII 的 125 MHz 收发时钟来自 PHY。B50612D 自己加 TX 时钟延时，所以 FPGA 侧 `tx_delay=0`。

105 MHz 不可用：MMCM 找不到同时满足 105/105/200 MHz 的配置。

### 3.2 CPU：VexiiRiscv

`hw/cpu_select.py` 中的配置：

- `cached` 变体，RV32IMC，M 模式；
- L1 指令缓存和数据缓存各 16 KB、4 路，数据缓存写回；
- BTB / GShare / RAS 分支预测，late ALU；
- 64 KB 4 路一致性 L2；
- 一致性 DMA 口（`--with-coherent-dma`）。

选择 VexiiRiscv 而不是 VexRiscv-SMP，是同一份基准固件实测出来的：

| | VexRiscv-SMP | VexiiRiscv |
|---|---|---|
| 主存顺序读 | 12 周期/字 | 4 周期/字 |
| memcpy | 14.7 周期/B | 1.7–2.4 周期/B |
| ChaCha20-Poly1305（硬件引擎） | 43.9 周期/B（CPU 搬数据） | **5.8 周期/B（DMA 引擎）** |
| Shadowsocks 单方向编解码 | 15 Mbit/s | **79 Mbit/s** |

结论：瓶颈不在加密运算本身，而在 CPU 的内存子系统（写直通缓存、没有突发）。VexiiRiscv 的写回缓存加上一致性 DMA 口，让加速器可以直接读写主存。

110 MHz 时加 `--relaxed-btb`。VexiiRiscv 执行级的 SRC2 路径在 125 MHz 差 0.889 ns，所以 CPU 本身的上限约为 112 MHz。

### 3.3 地址空间

| 区域 | 基址 | 大小 | 说明 |
|---|---|---|---|
| ROM | `0x0000_0000` | 64 KB | LiteX BIOS |
| SPI Flash | `0x0100_0000` | 16 MB | 内存映射只读；规则数据库在原地查找 |
| SRAM | `0x1000_0000` | 8 KB | BIOS 数据 / 栈 |
| 主存 | `0x4000_0000` | 8 MB | 固件 + 约 7 MB 堆 |
| CSR | `0xF000_0000` | 64 KB | 外设寄存器 |
| CLINT | `0xF001_0000` | 64 KB | 定时器（采样分析器用） |
| PLIC | `0xF0C0_0000` | 4 MB | 中断控制器 |

Flash 布局：

| 偏移 | 大小 | 内容 |
|---|---|---|
| `0x000000` | — | 比特流 |
| `0x400000` | — | 固件（BIOS flashboot 格式：长度 + CRC32 + 镜像） |
| `0x800000` | 7 MB | 规则数据库 |
| `0xF00000` | 1 MB | 配置（首行 `#i9cfg`） |

### 3.4 存储子系统：在没有 DQM 的 SDRAM 上正确运行

这块板子 SDRAM 的数据掩码引脚接地，任何部分写都会破坏同一个字里的相邻字节。存储子系统的设计有三层：

1. **CPU 侧**：VexiiRiscv 的 L2 只向内存写整行。CPU 的直接内存总线再经过 LiteDRAM 的 AXI 前端（`add_sdram_guarded()`），残余的部分写在这里做读-改-写。
2. **监测**：`memguard` 统计总线上带部分字节选通的写，`memmon` 统计最终到达 SDRAM 的部分写。后者必须为 0，真板和仿真实测都是 0。
3. **加速器**：写经一致性 DMA 口进入 L2。DMA 写端（`WriteAligner`）为首尾的不完整字生成字节选通，这些部分写在 L2 里合并，L2 只向内存写整行。

SDRAM PHY（`hw/sdrphy.py`，`I9SDRPHY`）解决了真板上读数据不稳定的问题。根因是四个问题叠加，修复如下：

- **IOB 打包**：全部 48 个输出 FF、32 个三态 FF、32 个 DQ 输入 FF 都放进 IOB，消除 fabric 走线偏斜。
- **读采样延迟线**：100 MHz / CL=2 下，读数据往返超过 `GENSDRPHY` 的 CL+1 拍。现在用一条 `rdly` 级的 `dq_i` 移位延迟线，`read_latency = cl + 2 + max_extra`。`rdly=1` 时有效相位窗口从 19/84 步扩大到 49–50/84 步（约 5.9 ns）。
- **上电序列**：严格按 M12L64322A 手册执行：200 µs NOP → Precharge All → 2× Auto Refresh → MRS。不再写厂商保留的 `A8=1` 测试模式。
- **时序参数**：采用最保守的 `-7` 速度等级时序。

真板结果：

| 主频 | 相位窗口 | Memtest | 写 / 读带宽 |
|---|---|---|---|
| 100 MHz | 49/84 步（210°） | 2 MiB + 2× 全量 8 MiB 通过 | 75.9 / 87.2 MiB/s |
| 110 MHz | 42/63 步（240°） | 2 MiB + 2× 全量 8 MiB 通过 | 82.1 / 89.8 MiB/s |

### 3.5 以太网 DMA（`hw/ethdma.py`）

它替换了 LiteEth 的 SRAM 槽位接口。

**收包**

- CPU 预先交给引擎 128 个 2 KB 缓冲区（每个 MAC）。
- 帧直接写进缓冲区，前面留 2 字节，让 IP 头 4 字节对齐。
- 写入的同时算出从第 14 字节起的一补和。固件只需加上伪首部就能校验 TCP / UDP，lwIP 的软件校验关掉。
- 缓冲区以自定义 pbuf 的形式**零拷贝借给 lwIP**，释放时还给引擎。可用缓冲区不足时改为拷贝，lwIP 持有 pbuf 不会把收包饿死。
- 8 KB 帧 FIFO（`PacketDropFIFO`）吸收突发，出错 / 溢出的帧整帧丢弃并计数。

**发包**

- 分散聚集：每帧最多 8 段，段地址任意字节对齐，直接读 lwIP 的 pbuf 链。
- 2 槽存储转发缓冲。
- 硬件计算并插入 TCP / UDP 校验和，软件只填伪首部和。

### 3.6 NAT 硬件快路径（`hw/natfast.py`）

位置：收包 FIFO 之后（帧已经过 CRC 校验）、收 DMA 之前。

**匹配**

- 帧头先缓冲 13 个字。
- 只处理满足以下条件的帧：IPv4 + TCP、没有 IP 选项、不是分片、TTL > 1、不带 SYN / FIN / RST、目的 MAC 是本机。
- 按五元组哈希查一张 **512 项直接映射流表**（BRAM，每项 194 位）。

**命中后**

- 改写 MAC、TTL、IP 地址 / 端口。
- 按 RFC 1624 增量更新 IP / TCP 校验和；差值由 CPU 在建表时预先算好，写进表项。
- 经包仲裁器从对面 MAC 直接发出，和那个口的发送 DMA 按帧轮流。
- 每项带 TCP 载荷字节计数，固件据此判断连接是否活跃。

**不命中**的帧原样交给 CPU。

流表完全由固件管理（见 4.7 节）。连接建立后写入，关闭、超时或 WAN 地址变化时删除。

### 3.7 AEAD 加密引擎（`hw/crypto/`）

两个引擎共用同一套命令模型：INIT / AAD / UPDATE / FINAL，另有"一次性"模式，一条命令完成整个 AEAD。

| 引擎 | 实现要点 | 实测（随机总线延迟单测） |
|---|---|---|
| ChaCha20-Poly1305（`chacha20poly1305_dma.py`） | AXI 突发预取、写 FIFO、密钥流双缓冲、末尾字节掩码；Poly1305 用 DSP 乘法，系数先打一拍，5 路乘积求和分两级流水（每 16 B 块 15 周期） | 1.50 周期/B |
| AES-GCM（`aesgcm_dma.py`） | AES 迭代实现，每周期一轮，轮密钥边算边用（AES-128 11 周期/块、AES-256 15 周期/块）；GHASH 每周期 8 位（16 周期/块），与下一块读入重叠 | 1.28 周期/B |

**DMA 前端**（`realign.py`）在两个引擎之间共用：

- **`SGReader`**：命令的源可以是一段，也可以是**描述符队列**。
  - CSR 写 `sg_addr` / `sg_len` 即入队，队列深 16 项，命令运行中可以继续补充。
  - 每段任意地址、任意长度，按 64 B 行突发、跨段预取。
  - 8 字节移位缓冲每拍打包出一个字。
- **`WriteAligner`**：目的地址任意，生成首尾字节选通，目的地址前后的字节不会被改写。

固件因此可以把 lwIP 收到的 pbuf 链原样交给引擎（`pc_aead_sg_begin()`），不需要先拼成连续缓冲区。代理路径上最后两次整块拷贝就此消失。

另有一个带 8 KB 缓冲区、由 CPU 搬数据的 ChaCha20-Poly1305 版本，给没有 DMA 口的 VexRiscv（Linux 版）用。

### 3.8 DMA 拷贝引擎（`hw/dmacopy.py`）

- 任意源 / 目的对齐的 memcpy，约 0.35–0.45 周期/B。
- 固件的 `memcpy` 对 ≥ 512 B 的内存间拷贝自动使用它；更小的拷贝由 CPU 完成，避免总线往返的固定开销。

### 3.9 其他外设

- **SPI Flash 主控**（LiteSPI）：x1，内存映射读，固件可以做 4 KiB 扇区擦除和页编程（用于保存配置）。比特流按 33 MHz 配置时钟、压缩格式加载。
- **控制台**：串口版走扩展板上的 CH347；JTAG 版用 BSCANE2 JTAG UART，同一根 FT2232H 线既加载比特流、又当控制台、又把固件送进内存。
- **MDIO**：两颗 PHY 共用，固件用 bit-bang 读链路状态。

### 3.10 时序收敛与资源

两个时序修复：

- 各 DMA 主设备的 AR / AW 都由寄存器驱动（命令先锁存再上总线），没有穿过 AXI 仲裁器的组合路径。
- 110 MHz 首版的两条失败路径都已修掉：Poly1305 的 `k → DSP PCIN`（系数先寄存），以及 AES 的启动信号驱动 S 盒 BRAM 地址（打一拍）。

110 MHz 版用默认策略时 WNS −0.382 ns。从同一份综合结果并行试了 6 种布局策略，只有 `ExtraNetDelay_high` 收敛（WNS +0.007 ns / WHS +0.020 ns）。`hw/i9plus_router.py` 在主频 >100 MHz 时默认使用它。

| 配置（Vivado 2022.2，xc7a50tfgg484-1） | LUT | FF | BRAM36 | DSP | WNS |
|---|---|---|---|---|---|
| VexRiscv-SMP + 缓冲引擎（Linux 版，100 MHz） | 12061 (37%) | 10067 | 60 | 24 | +0.19 ns |
| VexiiRiscv + 以太网 / 加密 / 拷贝 DMA（100 MHz） | 17302 (53%) | 17557 | 56.5 | 24 | +0.24 ns |
| + AES-GCM + SPI Flash 主控（100 MHz） | 21877 (67%) | 19882 | 61.5 | 24 | +0.085 ns |
| **+ 分散聚集 + NAT 快路径（110 MHz，当前）** | **25205 (77.3%)** | **22207 (34.1%)** | **67 (89.3%)** | 24 | **+0.007 ns** |

---

## 4. 固件设计（`sw/baremetal/router`）

### 4.1 运行模型

单核裸机，M 模式，没有操作系统、没有线程。除了采样分析器的定时器中断，不使用中断。整个固件是一个轮询主循环：

```
for (;;) {
    con_drain();                  // 控制台缓冲 → UART FIFO（不阻塞）
    liteeth_poll(LAN, 16);        // 每个 MAC 每轮最多处理 16 帧
    liteeth_poll(WAN, 16);
    sys_check_timeouts();         // lwIP 定时器：TCP、DHCP 客户端、DNS、SNTP
    proxy_poll();                 // 批量泵送 + 连接回收 + UDP/NAT 维护（每 50 ms 一次周期检查）
    phy_poll();                   // 每 10 s 读一次 PHY 链路（约 0.9 ms）
    每 2 s 打印统计
}
```

**主循环中的任何一步都不允许长时间阻塞。** 千兆突发下 128 个收包缓冲大约 1.5 ms 就会填满，这是真板调试中得到的硬约束（见第 8 节）。

### 4.2 lwIP 2.2.1 与五个补丁

固件用 NO_SYS 模式，五个补丁放在 `sw/baremetal/lwip-patches/`：

| 补丁 | 作用 |
|---|---|
| 0001 透明 TCP 拦截 | `LWIP_HOOK_IP4_INTERCEPT`：LAN 口进来、目的地址是任意主机的 TCP 也可以在本机终结；catch-all 监听器接收所有端口，新 pcb 的本地地址就是客户端原来的目的地址 |
| 0002 UDP catch-all | 没有绑定 pcb 的 UDP 交给一个兜底 pcb（UDP 代理） |
| 0003 TCP 连接索引 | 按四元组建哈希索引（包括 TIME-WAIT），收包查找不再遍历链表 |
| 0004 零拷贝发送 `tcp_write_ref()` | 报文段引用另一个 pbuf 的切片（持有引用），代理把解密结果直接交给 lwIP，不再复制 |
| 0005 按索引分配本地端口 | 新连接的本地端口只需在四元组索引里唯一，不用遍历所有 pcb 列表 |

0003 和 0005 合起来，让上千条连接时新连接的建立开销不随连接数增长。

**关键参数**（`lwipopts.h`）

- `TCP_WND = 42 × MSS`（61,320 B）。故意小于 64 KB，保证 `pbuf_cat` 的 16 位 `tot_len` 不溢出。
- 开窗口缩放。
- `TCP_SND_BUF = 64 × MSS`。
- pcb / 报文段池上限 16384 / 32768。实际受内存限制，按需分配。

### 4.3 内存管理

全部动态内存来自同一个约 7 MB 的堆，包括 lwIP 的 pcb、报文段、pbuf，以及代理的连接记录、会话和 UDP 流。分配器的结构：

- 小块：按大小分级，16 KiB slab，O(1) 查表定级；slab 全空时还给公共池。
- 大块：首次适配，相邻空闲块合并。

所以 TCP 和 UDP 按需互相腾挪，没有固定的连接池。

**接纳控制**

- 新的代理连接需要剩余内存高于 1 MB，新的 UDP 流需要高于 768 KB。
- 不够时先淘汰空闲最久的：TCP 空闲 30 s 以上、UDP 空闲 10 s 以上。
- 网卡收包缓冲紧张时，把滞留在 DMA 缓冲区里的数据挪到堆上。

每条代理连接常驻约 1 KB：记录约 200 B，会话几百 B，再加两个 pcb。

### 4.4 流量分类

```mermaid
flowchart TD
    A[帧进入 MAC] --> B{NAT 快路径流表命中?}
    B -- 是 --> HW[硬件改写, 从对面 MAC 发出]
    B -- 否 --> C[收 DMA → 零拷贝 pbuf → lwIP ip4_input]
    C --> D{i9_ip4_input 钩子}
    D -- TCP 且属于 NAT 映射 / SYN 判定为直连 --> N[tcp_nat: 软件改写转发; 建立后写入硬件流表]
    D -- ICMP echo --> P[ping NAT, 按 ID 映射]
    D -- 其他 IP 协议 GRE/ESP... --> G[按协议改写源地址直连]
    D -- UDP --> U{有绑定的 pcb?}
    U -- DHCP 67 / DNS 53 --> S[DHCP 服务 / DNS 中继]
    U -- 否 --> UP[udp_proxy: 规则 → 直连 NAT / SS UDP / VMess 流]
    D -- 其余 TCP --> T[透明拦截: lwIP 在本机终结]
    T --> X[proxy_lwip: 嗅探 TLS SNI / HTTP Host → 规则 → 出站协议]
```

**直连判定发生在 SYN 上**：

1. DNS 中继记录应答里的 A 记录，建立"地址 → 查询的域名"映射，共 1024 条。
2. 如果客户端 SYN 的目的地址唯一对应一个域名，并且这个域名按规则匹配到 DIRECT，连接直接进入 NAT。
3. 如果没有域名，但匹配到的规则排在所有域名规则之前，同样进入 NAT。
4. 其他情况由 lwIP 终结，交给代理引擎。代理引擎嗅探 TLS SNI 或 HTTP Host 后再匹配规则，按域名发给代理服务器，避开本地 DNS 污染。

### 4.5 代理连接引擎（`proxy_lwip.c`）

**没有数据缓冲区的连接**

- 每条连接只有一条约 200 B 的记录和一个协议会话。
- 收到的数据留在 lwIP 的 pbuf 里。只有当另一侧发送队列能接收时，才解码、发送，然后 `tcp_recved()` 开窗。
- 结果是慢的一侧通过 TCP 窗口限住快的一侧，内存占用和连接数近似线性。

**批量泵送**

- lwIP 的回调（收到数据、发送确认）不直接编解码，只把连接挂到"待泵送"链表上。
- `proxy_poll()` 一开始统一泵送；此时两个 MAC 这一轮收到的帧已经全部处理完。
- CPU 忙时帧在收队列里攒着，一次泵送把一批 TCP 段编成一个协议块。1 MB Shadowsocks 上传时，WAN 侧发出的帧从 1361 降到 768，对端 ACK 从 1033 降到 617，上传吞吐翻倍。

**零拷贝加解密**

- 泵送时把输入侧的 pbuf 链（最多 48 段）作为描述符直接交给 AEAD 引擎。
- 引擎把结果写进一个新分配的连续 pbuf，再用 `tcp_write_ref()` 交给 lwIP。
- CPU 只读写协议头（长度字段、salt、nonce 等）。

**引擎忙等期间发包**

- 引擎处理 ≥ 1 KB 的命令时，调用一次钩子 `pc_aead_busy_hook`。
- 钩子对当前方向的输出 pcb 执行 `tcp_output()`，把前几步排队的段发出去，让 CPU 和加密引擎并行。

**回滚**

- 发送队列满或内存紧张时，撤销本次编解码（会话快照只存每步会变的前几十字节），稍后重试，不会断开连接。

**超时**

- 空闲 300 s 关闭。
- 达到上限时，新连接替换空闲 30 s 以上的连接。
- 连接的异常结束按原因计数：客户端 / 远端的 RST、abort、其他错误，以及编解码失败、空闲超时。

### 4.6 proxy-core（`sw/proxy/core`）

proxy-core 是可移植的 C99 库，同时用在裸机固件、Linux 守护进程和主机测试里。

**协议接口**（`pc_proto.h`）

- 协议只是编解码器：不做 I/O，**不持有数据缓冲区**。
- 下行按"步"在调用方的缓冲区里就地解码。
- 会话可以快照 / 恢复（`snap_size` 只覆盖会变的前缀）。
- 钩子 `rx_sg()` / `tx_sg()` 声明某一步是否只通过 AEAD 读输入；满足条件时代理引擎直接走分散聚集。

**协议**（均已与 shadowsocks-rust 1.25、sing-box 1.12 实测互通）

| `type` | 加密 / 说明 | TCP | UDP |
|---|---|---|---|
| `ss` | chacha20-ietf-poly1305、aes-128-gcm、aes-256-gcm | ✓ | ✓（UDP 中继） |
| `ss` | 2022-blake3-aes-128-gcm / aes-256-gcm / chacha20-poly1305（单用户） | ✓ | ✓ |
| `vmess` | AEAD 头（alterId 0）；auto / aes-128-gcm / chacha20-poly1305 / none / zero | ✓ | ✓（走 TCP 流） |
| `vless` | REALITY（TLS 1.3，`flow` 为空或 `xtls-rprx-vision`）；记录层 AES-128/256-GCM、ChaCha20-Poly1305；Vision 内层是 TLS 1.3 时握手后直通 | ✓ | — |
| `socks5` | 可选用户名密码 | ✓ | — |
| `http` | CONNECT，可选 Basic 认证 | ✓ | — |

VMess 和 SS 2022 带时间戳，固件先用 SNTP 对时，对时之前不建立这两种会话。

**VMess 头部 KDF 缓存**：VMess 头部的 KDF 是三层嵌套的 HMAC-SHA256，其中常量层的 ipad / opad 中间状态可以缓存。每个连接的 SHA-256 压缩次数因此从约 236 次降到约 110 次。

**密码学**

- 算法：ChaCha20-Poly1305、AES-GCM、SHA-1 / SHA-256 / SHA-384 / SHA-512、HMAC / HKDF、TLS 1.3 密钥派生、BLAKE3、SHAKE128、XChaCha20、X25519、MD5、CRC32、FNV-1a。
- 全部对照公开向量或 Python 参考实现测试。
- `pc_aead.c` 在运行时选择硬件引擎或软件实现；引擎支持任意对齐和分散聚集时直接下发描述符。

**配置与规则**

- 配置是 mihomo 风格 YAML 的子集。
- 支持的规则：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`SRC-IP-CIDR`、`SRC-MAC`、`DST-PORT`、`NETWORK`、`GEOIP`、`GEOSITE`、`RULE-SET`、`MATCH`，以及 `select` 型代理组。
- 匹配不逐条比较：精确域名、域名后缀和 IP-CIDR 前缀分别建哈希索引，代价与规则条数无关。主机上 5 万条规则加载 37 ms，每次匹配 0.4 µs。
- 大规则集（国家 IP 段、GEOSITE、rule-providers）用 `scripts/mkruledb.py` 生成数据库，放在 Flash 里原地查找，不占内存：
  - IP 段合并成有序区间，二分查找；
  - 域名集是开放寻址哈希表，逐级查后缀。

### 4.7 TCP NAT 与硬件流表管理（`tcp_nat.c`）

**软件 NAT**

- 独立的 WAN 端口段 16384–49151，4096 桶哈希。
- 超时：SYN 阶段 30 s、已建立 30 min、FIN 之后 10 s。
- ICMP 差错（PMTU、TTL）映射回客户端。

**下发硬件**的时机：见到回包之后，再见到客户端一个不带 SYN / FIN / RST 的包。固件按硬件的哈希函数计算两个方向的表项位置，预先算好校验和差值后写入。

**活跃度**：固件定期读硬件的字节计数并累加到连接上，作为活跃判断和流量统计的依据。

**槽位竞争**：流表直接映射，一条连接占两个槽。

- 新连接需要的槽位被占用时，如果占用者 2 s 内没有任何硬件转发字节，就把它移回软件 NAT（连接不断），把槽位让给新连接。
- 如果占用者是活跃的，新连接留在软件里。

这个策略来自真板调试（见第 8 节）。

**失效**：WAN 地址变化时整表冲刷。

### 4.8 UDP、ICMP 与其他协议

**UDP**（`udp_proxy.c`）

- 按 LAN 源端口建流，按规则分流：
  - 直连走 NAT，每个 LAN 端口对应一个 WAN 端口，全锥形；
  - `ss` 走服务器的 UDP 端口；
  - `vmess` 每个（源，目的）对建一条 TCP 流，每个数据报一个 chunk。
- 只有配置了 `udp: true` 的代理才转发 UDP，和 mihomo 一致。
- 回包以 LAN 主机原来发往的地址为源。
- 组播 / 广播（mDNS、SSDP、LLMNR …）只在链路本地有效，不转发，只计数。

**ICMP 与其他协议**（`nat_icmp.c`）

- ICMP echo 按 ID 做 NAT（64 项）。
- GRE、ESP、SCTP 等改写源地址直连；同一远端地址的同一协议，同时只给一台 LAN 主机用。

**范围**

- 路由器不在 LAN 侧提供 IPv6，客户端只走 IPv4，所以不存在绕过代理的 IPv6 通路。

### 4.9 网络服务与控制面

| 服务 | 说明 |
|---|---|
| LAN | 192.168.10.1/24 |
| DHCP 服务 | 地址池 .100–.199，租期 12 h |
| DNS 中继 | 发往任意地址 53 端口的查询都被劫持，转发到上游，再以客户端原来查询的地址作为源回复；同时记录地址 → 域名映射，供规则使用 |
| WAN | DHCP 客户端，或在配置里写静态地址 |
| SNTP | 默认 pool.ntp.org，可在配置里改 |
| 控制 API（`:9090`，Bearer token） | mihomo REST 的子集，见下 |

控制 API 的接口：

| 接口 | 作用 |
|---|---|
| `GET /version` | 版本 |
| `GET /configs`、`GET /configs/raw` | 当前配置 |
| `PUT /configs` | 替换规则、代理和组；新配置立即用于新连接，正在进行的连接不受影响；同时写回 Flash（扇区擦除 + 编程 + 回读校验） |
| `GET /proxies`、`PUT /proxies/<组>` | 查看代理 / 切换组成员 |
| `GET /rules` | 规则 |
| `GET/DELETE /connections`、`DELETE /connections/<id>` | 查看 / 断开连接 |
| `GET /ruledb` | Flash 规则数据库的分区信息 |

配置有三个来源，按优先级：

1. Flash `0xF00000` 处的配置（首行 `#i9cfg`）；
2. 编译进固件的配置（`make CONFIG=xxx.yaml`）；
3. 运行时通过 API 替换的配置。

### 4.10 可观测性

- **统计**：每 2 s 输出一组统计：
  - 两个口的收发 / 丢弃、DNS 计数、堆用量；
  - 代理连接数与结束原因；
  - NAT 软件 / 硬件流数、硬件转发帧数、被移回软件的空闲流数；
  - UDP 流数；DHCP 计数；
  - 两颗 PHY 的链路速率 / 双工；
  - 以太网 DMA 的溢出 / 帧错误 / 校验和错误；
  - `memguard` 部分写计数。
- **采样分析器**（编译选项 `PROFILE=1`）：CLINT 定时中断采样 PC，按 64 B 分桶；每次传输后输出热点，`scripts/prof_report.py` 映射到函数。
- **控制台**：用链接选项 `--wrap=uart_write` 接管所有输出。
  - 开机和 trap 时同步写 UART；
  - 进入主循环后只写 32 KB 缓冲，由主循环按 UART FIFO 余量送出；
  - 慢速的 JTAG 控制台因此不再阻塞转发。
- **异常**：固件接管 `mtvec`，任何异常都打印 `mcause` / `mepc` / `mtval` / `ra` 并停机；不会像 LiteX 默认处理那样悄悄重新执行。

---

## 5. 数据通路示例

### 5.1 Shadowsocks 下行（服务器 → 客户端）

```
WAN MAC → 收 FIFO → (流表不命中) → 收 DMA 写入 2 KB 缓冲 + 硬件一补和
        → 自定义 pbuf（零拷贝借给 lwIP）→ lwIP TCP（远端 pcb）收包，校验和由硬件结果确认
        → 回调：连接挂到待泵送链表
proxy_poll → pend_flush → pump_down：
        CPU 解析 SS 块头（2 B 长度 + 16 B 标签，长度本身也经 AEAD 解密）
        → 把 r_in 的 pbuf 链作为 SG 描述符交给 AEAD 引擎（任意对齐，跨 pbuf）
        → 引擎把明文写进新分配的 tx pbuf，并校验标签
        → tcp_write_ref(客户端 pcb, tx)：报文段引用 tx（零拷贝）
        → 引擎忙等期间钩子里 tcp_output() 先发出已排队的段
        → tcp_recved(远端 pcb) 开窗
lwIP 输出 → 发 DMA 分散聚集读 pbuf 链 + 硬件插入 TCP 校验和 → LAN MAC
```

载荷在整条路径上只被引擎读一次、写一次，CPU 不碰载荷字节。

### 5.2 直连 TCP（NAT + 硬件快路径）

```
客户端 SYN → i9_ip4_input → tcp_nat：规则判定 DIRECT → 分配 WAN 端口，软件改写转发
服务器 SYN-ACK → 软件反向改写
客户端第一个纯 ACK / 数据 → 两个方向的映射写入硬件流表
之后的数据和 ACK → natfast 在 MAC 之间直接改写转发（CPU 不参与）
FIN / RST → 仍上送 CPU → 关闭后收回计数、删表项
```

---

## 6. 验证体系

系统按五层验证，从 RTL 一直到真板：

| 层次 | 内容 | 规模 |
|---|---|---|
| 1. RTL 单元测试（Migen 仿真） | 每个加速器配一个随机总线延迟的 AXI 存储模型，加突发规则检查和逐字节比对：`test_ethdma.py`、`test_dmacopy.py`、`test_natfast.py`（各类帧 × 随机间隔 / 背压，对照 Python 参考的改写结果和计数）、两个加密引擎的 DMA 测试（随机源 / 目的 / AAD 字节偏移、原地操作、随机切成 1–16 段的分散源，检查目的地址前后字节不变） | ChaCha 61 项、AES-GCM 38 项、NAT 8 个随机种子 |
| 2. 主机单元测试 | proxy-core（密码学向量、协议往返、配置 / 规则 / 规则数据库、分散聚集路径、会话快照前缀），ASan + UBSan | 152 项 |
| 3. Linux 端到端 | Docker 里的 `proxyd` / `udp_check` 对接真实的 shadowsocks-rust 和 sing-box，全部协议的 TCP + UDP | 全协议 |
| 4. 全系统周期精确仿真 | 真实 SoC（同 CPU、同内存映射、同加速器）在 Verilator 中运行；LAN / WAN 两个 MAC 接到主机 TAP 口；主机侧运行真实的 ssserver、sing-box、HTTP、DNS、NTP 服务 | 41 项检查 |
| 5. 真板 | SDRAM 相位扫描与全量 memtest、固件启动、两个网口接网线实测 | 见第 8 节 |

第 4 层的 41 项检查包括：

- 各协议 1 MB 上下行完整性（md5 校验）；
- 直连、NAT 上下行；
- 6 条并行连接，以及 1000 条同时在线的并发连接；
- 规则：DOMAIN-SUFFIX → REJECT、IP-CIDR、GEOIP / RULE-SET（Flash 规则数据库）；
- DNS 劫持、ICMP NAT、其他 IP 协议直连、SNTP；
- 控制 API：鉴权、替换配置并写入 Flash、切换代理组、断开全部连接。

吞吐由固件自己的周期计数换算，主机实时性不影响结果。开启 `E2E_PROFILE=1` 时还输出每次传输的热点函数。

**这套验证抓到的典型缺陷**

- **零拷贝转发丢数据**：零拷贝转发用 `pbuf_dechain()` 拆下第一个 pbuf，而 lwIP 会顺带释放链尾的唯一引用，数据整段丢失。批量泵送让 pbuf 链变得常见之后才暴露。
- **1000 并发时的误杀**：先取时间、后泵送，泵送把连接的最后活跃时间设成比"现在"更晚，无符号相减下溢，连接被当成空闲 300 s 直接关闭。现在所有时间比较一律用有符号差值。
- **分析器测量陷阱**：分析器输出热点时扫描计数的开销恰好算进下一次传输，曾让直连的测量值低约 20%。

---

## 7. 性能

### 7.1 代理吞吐的优化历程

仿真条件：1 MB 传输，按固件周期换算到 100 MHz，单位 Mbit/s。

| 阶段 | SS 下载 | SS 上传 | 直连（代理终结） |
|---|---|---|---|
| CPU 从 MAC 的 SRAM 槽位拷贝帧 | 5.9 | 18.9 | 25.6 |
| + 以太网 DMA（零拷贝收、分散聚集发、硬件校验和） | 32.0 | 32.3 | 75.2 |
| + 非对齐 memcpy、载荷对齐、整行 DMA 写 | 41.4 | 38.3 | 76.1 |
| + 加密引擎 AXI 突发 + 一次性 AEAD | 51.2 | 42.0 | 75.8 |
| + DMA 拷贝引擎 | 65.9 | 54.1 | 85.1 |
| + 无缓冲会话（支持上千连接）、多协议 | 66.0 | 47.3 | 79.1 |
| + 加密 DMA 任意对齐 / 分散聚集、快照缩小 | 78.3 | 47.1 | 95.8 |
| **+ 批量泵送、KDF 缓存、忙等发包（当前）** | **108.7** | **103.5** | **125.3** |

### 7.2 当前各出站

| 出站 | 下载 | 上传 |
|---|---|---|
| Shadowsocks chacha20-ietf-poly1305（ChaCha 引擎） | 108.7 | 103.5 |
| Shadowsocks aes-256-gcm（AES-GCM 引擎） | 103.0 | 102.7 |
| VMess chacha20-poly1305 | 97.7 | — |
| VMess aes-128-gcm（AES-GCM 引擎） | 99.0 | — |
| 直连 NAT（硬件快路径） | 724.5 | 593.7 |

说明：

- 仿真里主机侧 TCP 按真实时间运行，SoC 比真实慢约 1000 倍，单次结果有 ±10% 左右的波动。VMess 包含建连时的头部 KDF，受宿主机负载影响更大（±15%）。
- 110 MHz 下，受 CPU 限制的部分再快约 10%。
- 直连 NAT 时 CPU 基本空闲，仿真里的速率受限于主机经 TAP 注入帧的速度；真板上限是千兆线速。

### 7.3 瓶颈分析

代理路径现在受限于 **单颗 CPU 跑 lwIP 和协议调度**，而不是 FPGA 资源。分析器采样显示：

- `memcpy` 曾占约 11%，分散聚集之后已经消失；
- 剩下的是等待加密引擎（14–24%，忙等钩子已部分重叠）和 lwIP 协议处理。

能在 SYN 上判定为直连的流量走硬件快路径，不受这个限制。

真板 Trojan（110 MHz，2026-12-16）：单连接 217–230 Mbit/s，3 路并行合计 225，多开连接不变快，确认是 CPU 到顶。
控制台的 `proxy crypto` 计数显示满速时约 44% 的 CPU 在加密路径上：把收到的帧交给 AES-GCM 引擎 28%、发送 8%；
其余是收包（WAN 零拷贝缓冲被占时的复制）、lwIP 和 LAN 侧 GSO。合计约 4 周期 / 字节。

### 7.4 内存容量

每条代理连接常驻约 1 KB。约 7 MB 的堆在没有大流量缓冲时可以容纳数千条连接，仿真实测 2000 条同时在线、0 失败。

---

## 8. 真板验证记录

测试方式：比特流加载到 FPGA SRAM，固件经 JTAG 引导，**没有写 Flash**。110 MHz。（这是 12-11 的第一轮；
之后的真板测试和 Flash 部署见第 10 章。）

**环境**

- WAN 接家用路由器，DHCP 拿到地址，NTP 同步。
- LAN 接一台电脑的 USB 千兆网卡，电脑经板子的 DHCP 拿到 192.168.10.100。
- 配置：`MATCH,DIRECT`。

**链路**

- 两颗 B50612D（MDIO 地址 0 / 1，id `0362:5e62`）都协商到 1000/full。
- 收包没有帧错误，也没有校验和错误。

**延迟**

| 目标 | 经板子 | 同一台电脑走 Wi-Fi |
|---|---|---|
| ping 板子 | 0.6 ms | — |
| ping 公网 DNS | 9.3 ms | 12.8 ms |

**吞吐**

- 从国内镜像站下载，经板子 231–332 Mbit/s，同时段 Wi-Fi 230–327 Mbit/s。瓶颈是外网带宽。
- 下行帧几乎全部由硬件快路径转发，CPU 只处理几千帧。

**上板时发现并修复的问题**

| 现象 | 根因 | 修复 |
|---|---|---|
| 一轮下载 WAN 收包溢出约 1 万帧 | 电脑上的代理客户端持有大量空闲长连接，占满直接映射流表的槽位，下载大流只能走软件转发 | 槽位按活跃度让出（4.7 节）；溢出降到约 1000 帧 |
| 剩余的溢出 | 主循环被阻塞：libliteeth 的 MDIO 读一次约 0.8 ms（每 10 s 链路检查共 4.6 ms）；每 2 s 一次的统计输出经 JTAG UART 忙等 6–15 ms，而 128 个收包缓冲在千兆突发下约 1.5 ms 就满 | 自写约 1 MHz 的 MDIO 读（链路检查 0.9 ms）；控制台改为排队输出（4.10 节）；溢出降到 0 |
| 日志最后一行总被截断 | LiteX 的中断模式 UART 在中断关闭时，不满 128 字节的输出一直留在软件环里 | 控制台接管后不再经过这个环 |
| LAN 的 mDNS / SSDP 被转发到 WAN | UDP catch-all 没有排除链路本地的组播 / 广播 | 丢弃并计数 |
| 访问路由器自身没开服务的端口时，被当成代理连接去"连自己" | TCP catch-all 没有排除本机地址 | 直接 RST |

真板调试还说明了一点：周期精确仿真抓得到协议和并发问题，但 **"主循环里任何毫秒级的阻塞都会变成丢包"** 这类问题，只有在真实线速的突发下才会暴露。

---

## 9. 局限与路线图

**当前局限**

- **协议**：VLESS 只支持 REALITY（`flow` 为空或 `xtls-rprx-vision`）。Trojan / vmess+tls 要校验证书链（RSA / ECDSA），没做。还没有 ws / grpc 传输、SS 插件、SS 2022 多用户。QUIC 系协议在这块板子上不现实。
- **UDP**：SOCKS5 / HTTP 出站不转发 UDP；UDP 规则只能按 IP 或 DNS 记录的域名匹配，不嗅探 QUIC 的 SNI。
- **IPv6**：不支持。traceroute 一类依赖 ICMP 差错报文的工具看不到中间跳，因为 TCP / UDP 在路由器上终结。
- **物理层**：LiteEth 的 7 系列 RGMII PHY 只支持千兆，对端必须是千兆口。
- **硬件流表**：直接映射，冲突时新连接只能走软件。
- **独立运行**：JTAG 控制台版在开机阶段需要有终端读取输出。脱机部署应使用串口控制台版本。
- **真板未测项**：代理协议还没有在真板上对真实服务器测吞吐。

**路线图**

1. 真板代理吞吐测试（用户配置编进固件）。
2. 硬件流表改为两路组相联，减少冲突。
3. Mode 2：嗅探 SNI / Host 并判定为直连之后，把连接 splice 进 NAT 快路径。
4. UDP 进硬件流表。
5. 硬件 TSO / LRO，减少 lwIP 每段的处理开销。
6. 第二颗 CPU 核，或把 lwIP 的部分路径硬件化，突破单核协议处理的上限。
7. ~~TLS 1.3 客户端~~：VLESS + REALITY 已做（见 10.3）；Trojan 还缺证书链校验。

---

## 10. 12-11 之后的改动

这一版的目标是把真板上的代理做快、让板子能脱机日常使用，并把空着的 FPGA 资源（主要是 DSP）用起来。
所有改动都先过单元测试和 Verilator 端到端回归，再加载到 SRAM 上板，最后才写 Flash。

### 10.1 真板上发现的瓶颈（按发现顺序）

| 现象 | 根因 | 修正 |
|---|---|---|
| 经代理的下载只有 60–100 Mbit/s | WAN 的 RX FIFO（8 KB ≈ 5 帧）吸收不了 Wi-Fi 聚合帧的线速突发 | RX FIFO 加大到 LAN 16 KB / WAN 32 KB（BIOS ROM 64 → 32 KB 腾出 BRAM） |
| 客户端一丢包，代理连接就塌到 0.5 Mbit/s | lwIP 发送端只有 Reno；macOS 的重复 ACK 会缩窗口，不触发快速重传；RTO 恒为 1.5 s | lwIP 补丁 0008：按 SACK 补发，按帧补发空洞；慢定时器 100 ms |
| VPS 下载时 WAN 溢出，主循环约 100 ms 不收帧 | 乱序队列在 2 MB 窗口下变成平方开销（`pbuf_cat` 从头走到尾、插入时线性查找） | 补丁 0009–0011（见 README） |
| 缓冲够用却仍然溢出 | VexiiRiscv 的 DMA 桥同一个 AXI ID 只放行一个突发；所有 DMA 主设备的 ID 恒为 0，每个 64 字节突发都要等上一个的响应 | 每个主设备轮换两个 ID，同时有 2 个突发在途 |
| RX 复制（memcpy）占约 20% CPU | 零拷贝缓冲被 lwIP 队列占着，空闲缓冲低于保留线后只能复制 | WAN 512 → 1024 个缓冲（索引 FIFO 放进 BRAM），保留线 50% |
| 发包路径占约 15% CPU | GSO 每帧都要拷头部模板进槽、重算校验和，并写 5–7 次 CSR | 硬件 TSO（10.2） |
| 107.69 MHz 的比特流起不来 | LiteX MMCM 求解器让 sys（107.30）和 SDRAM（108.52）时钟用了不同的分频 | `_CRG` 强制两者同一整数分频（README「LiteX MMCM 的坑」） |
| 路由器作为发送方时，2% 丢包就让 1 MB 传输从 30 ms 变成 0.3–1 s | 补丁 0008 只在整个 GSO 段（11 帧）都被 SACK 时才算重复 ACK；Linux 接收端每个 ACK 都调大窗口，「窗口不变」也不成立；尾部丢包凑不满 3 个重复 ACK | 补丁 0012：SACK 右沿前进即算重复 ACK，Early Retransmit，恢复期间按帧增窗；回到 31–41 ms |
| 上千条连接同时建立 / 关闭时主循环一步卡 10–23 ms；Trojan 首次握手在软件 RSA 上卡约 30 ms | lwIP 摘除 pcb 要遍历链表、TCP 定时器一次走完所有 pcb；证书链验签是 2048–4096 位模幂 | 补丁 0014（O(1) 摘除）、0015（定时器分片），收包 / 定时器 / 代理各有时间预算；RSA 引擎（10.2）。真板最长一步 12.8 ms（首次验链），之后 5.8 ms |
| 板子卡死时只能拔电；软复位后多数时候 1.5–2.5 分钟不通，偶尔回不来 | 没有看门狗；`soc_rst` 直接复位 CPU，旧 CRG 用 25 MHz 采样 1 周期脉冲，约 3/4 只复位了 CPU：DMA 引擎拿着旧 RX 缓冲，固件按交出顺序认帧，全部读错；BIOS 内存测试时 DMA 写入会让它停住 | 软件 + 硬件看门狗与复位记录；CRG 把 `soc_rst` 展宽成 16 周期 MMCM 复位；固件复位前按住 PHY、在 `ctrl_scratch` 留标记，开机发现只复位了 CPU 就再复位。真板 12 次软复位全部 6–7 s 恢复 |

### 10.2 新硬件

- **TSO**（`hw/ethdma.py` `EthTxDMA`）：
  - 同一个大段的每一帧都引用段自己的头部；`tx_csum` CSR 增加 `tso / first / last / n` 字段。
  - 引擎在打包写帧缓冲时按固定偏移改写 IP 总长、IP ID（每帧 +1）、TCP 序号（每帧 +n），非末帧清 FIN/PSH。
  - 新增 `PATCH_IP` 状态写回 IP 校验和，`TSO_SUM` 状态补入本帧 TCP 长度。
  - 单元测试：切出的帧与标准协议栈逐字节一致。
- **X25519 引擎**（`hw/crypto/x25519.py`）：
  - 15 个 17 位肢，15 个 DSP 组成脉动乘法链，后接进位 / 折叠流水级。
  - 一块 RAMB18 做寄存器堆；微码执行 Montgomery 阶梯（每步 18 个运算）和求逆，按标量位映射槽号完成交换，恒定时间。
  - 每次标量乘固定 272869 周期。
  - 单元测试覆盖 771 个单独运算，以及 RFC 7748 向量和随机向量。
- **DSP 化**：ChaCha 的 16 个 32 位加法、Poly1305 的部分和、约简和标签加法都标了 `use_dsp`。DSP 从 24 个增加到 75 个，
  LUT 反而少了 852 个（这个数已包含 X25519 引擎）。
- **时序修整**：
  - `AXIBurstReader` 只要能放下一个整突发就接受命令；
  - dmacopy 的读地址和剩余字数改成按突发递增的寄存器；
  - RX 校验和每个字先打一拍再累加。
- **XADC 温度监控**（`hw/common.py` `add_xadc()`）。
- **状态灯**（`add_status_leds`）：XI050B4 底板的 4 颗蓝灯和 RJ45 绿/黄灯接在 FPGA 普通 IO 上（PHY 的 LED 脚没引出），
  由固件按链路、角色、流量每 100 ms 刷新。
- **网口交叉开关**（`hw/ethdma.py` `PortSwap`）：两个 PHY 的 MAC 核与两套 DMA 之间的 2×2 开关（sys 时钟一侧），
  固件找到上游在哪个口后设置。LAN / WAN 两套 DMA 的缓冲数、FIFO 大小和 NAT 快路径方向不同，开关让它们跟着网线走。
  107.5 MHz 下 Explore 布局 WNS +0.088 ns。
- **RSA 模幂引擎**（`hw/crypto/rsa.py`）：32 个处理单元（每个 2 个 DSP）的脉动 Montgomery 乘法，17 位肢，模数最长
  4096 位；8 个操作数槽在一块 RAMB36，平方-乘由状态机完成。给 Trojan 的证书链和 CertificateVerify 验签：
  2048 位公钥运算真板 467 µs（软件 23.9 ms）。
- **去掉 ChaCha 引擎**（`--no-chacha`，约 5.7k LUT、50 个 DSP）：用户的节点都是 AES-GCM，软件 ChaCha 兜底。
  省出的资源放 RSA 引擎和看门狗，并让 110 MHz 收敛（`Explore` WNS +0.040 ns，10 种布局 3 种收敛）。
- **硬件看门狗**（LiteX `Watchdog`，20 s，由定时器中断喂）与 **CRG 复位展宽**（`_CRG`：`soc_rst` / 看门狗复位的上升沿
  → 16 个 sys 周期的 MMCM 复位，25 MHz 采样一定能采到，且不会把 MMCM 永远按在复位里）。
- **SHA-256 压缩引擎**（`hw/crypto/sha256.py`，可选）：每块 65 拍，VLESS 握手的软件 SHA-256 约 600 k 周期可省掉大半；
  只多约 360 个 LUT，但带上它的 SoC 在 107.5 MHz 下 27 种实现都差 0.06–0.5 ns（最差路径在 CPU 内），生产版不带。

### 10.3 新固件功能

- 窗口自动调节：按 RTT 和每个 RTT 的收发量调整，接收窗口单连接 1–2 MB（随 RTT，11 KB/ms；真实线路上 3 MB 更慢：服务器慢启动冲过线路缓冲，成批丢包）、全部连接共 5 MB，发送缓冲 2 MB / 3 MB，空闲 2 s 后收回；内存不足时上限随之降低，并拒收大窗口连接的乱序数据（补丁 0018）。
  真实外网上的单连接吞吐原来受 64 KB 窗口限制。
- simple-obfs（http）：机场常见的 ss + obfs 节点可以直接用。
- url-test / fallback 健康检查。
- 代理链（`dialer-proxy` / `underlying-proxy`）：经 lwIP 回环把连接交回给自己，复用全部转发逻辑。
- 温控。
- `PUT /configs?save=false`。
- 出站域名合并解析。
- 内置全直连的兜底配置。
- VLESS + REALITY（`proto_vless.c`）：自带 TLS 1.3 客户端，ClientHello 仿 Chrome。
  - REALITY 认证与证书 HMAC 校验；三种 TLS 1.3 套件，记录层走 AEAD 引擎，上下行都走分散聚集。
  - 每条连接 3 次 X25519 在引擎上，其中 2 次由主循环异步预算（引擎计算时主循环照常转发）。
  - 握手：HMAC 密钥状态复用、ClientHello 等选定哈希后再算、REALITY 封装走 AES-GCM 引擎（长 AAD），1 MB 传输的总周期少 5.3%。
  - 仿真对 sing-box 1 MB（含握手）：下载 186、上传 157–212 Mbit/s。
  - XTLS-Vision：内层是 TLS 1.3 时，握手完成后两个方向各自转为直通，不再加 REALITY 记录层。
- lwIP 补丁 0013：Tail Loss Probe。长连接上一轮的最后几帧丢了时，PTO（2 × SRTT，至少 50 ms）后重发最后一帧，
  不再等约 2 s 的重传超时。
- **Trojan**（`proto_trojan.c`）：TLS 1.3 客户端（X25519，三种套件，记录层走 AEAD 引擎），证书链按内置 RSA 根证书校验
  （`pc_x509.c`、`pc_rsa.c`，有引擎时走引擎），验过的链缓存 8 条。真板单连接 217–230 Mbit/s，受 CPU 限制（7.3）。
- **看门狗与复位记录**：trap、lwIP 断言立即复位，主循环 8 s 不走由定时器中断复位，CPU 卡在总线上由硬件看门狗复位；
  原因和现场（mcause、PC、运行时长、连接数……）记在主内存最后 256 字节，下次开机打印，`/version` 的 `watchdog` 可查。
- **控制台日志**：控制台输出带时间戳存在内存里（开机 32 KB + 最近 192 KB），`GET /debug/console` 读（底板没引出串口）。
- 网口角色自动检测（`portdet.c`）：在 LAN 一侧探测上游（DHCP DISCOVER / 对网关的 ARP），有应答就对调两个口；
  确认之前 LAN 的 DHCP 服务不应答。
- 详见 README 的固件一节。

### 10.4 部署

板子从 Flash 启动、日常使用。每次写 Flash 都按同一个流程：

1. 整片读出备份；
2. 写入时带 `--verify`；
3. 写完再整片回读，逐区比对；
4. 上电验收：控制接口、经代理的 HTTP 和 UDP（NTP）、直连、局域网 NAT、温度。

当前 Flash 里是 110 MHz 版（2026-12-16 起：RSA 引擎、硬件看门狗、CRG 复位展宽，无 ChaCha 引擎）。之前依次是
100 MHz 版（TSO + WAN 1024 + DSP / X25519）和 107.5 MHz 版（交叉开关、状态灯、按键）。

### 10.5 还能做的

- 提频：让 late-ALU 的分支晚一拍跳转（VexiiRiscv `Param.scala` 里 late-ALU 的 `jumpAt` 写死为 `lateAluAt`），
  或去掉 GShare / late ALU。有 CPU 正确性风险，需要大量回归。
- 代理加密路径：Trojan 满速时 28% 的 CPU 花在把收到的帧交给 AES-GCM 引擎上（7.3），可以让引擎的 DMA 直接按
  帧链读写（分散聚集），并减少 WAN 收包复制。
- X25519 两套乘法器并行（再用 15 个 DSP）：评估后不做，VLESS 建连路径上只剩 1 次标量乘，每条连接最多省 1.3 ms。
- SHA-256 引擎要等时序有余量（例如去掉 GShare 或改 late-ALU 跳转后）才能放进生产版。

- 硬件流表两路组相联；UDP 进硬件流表。

---

## 附录 A：代码结构

| 目录 | 内容 | 规模 |
|---|---|---|
| `hw/` | SoC 顶层、平台引脚、SDRAM PHY、以太网 DMA、NAT 快路径、拷贝引擎、AXI DMA 公共件 + 单元测试 | 约 2,800 行 Python（Migen / LiteX） |
| `hw/crypto/` | ChaCha20-Poly1305（缓冲版 / DMA 版）、AES-GCM、realign / SG 前端、Python 参考实现 + 测试 | 约 2,300 行 |
| `sim/` | Verilator 仿真 SoC、SPI NOR Flash 模型 | 约 800 行 |
| `sw/baremetal/router/` | 裸机路由固件：主循环、网卡驱动、DHCP、DNS、代理引擎、UDP 代理、TCP NAT、ICMP NAT、控制 API、Flash | 约 3,800 行 C |
| `sw/baremetal/common/` | 平台层：分配器、memcpy 分流、时间 | 约 400 行 |
| `sw/baremetal/lwip-patches/` | lwIP 补丁 ×18 | — |
| `sw/proxy/core/` | proxy-core：密码学、AEAD 后端、协议插件、配置 / 规则 / 规则数据库 / 嗅探 | 约 3,800 行 C |
| `sw/proxy/test/` | 主机单元测试、Linux 端到端、仿真端到端 | 约 1,500 行 |
| `sw/proxy/linux/`、`sw/buildroot/`、`sw/bootimg/`、`sw/dts/` | Linux 版：`proxyd`、Buildroot 外部树、加载器、设备树 | — |
| `scripts/`、`env/` | 构建容器、依赖版本锁、同步、板端烧写 / 引导、JTAG 控制台记录、仿真测试、规则数据库生成、分析器报告 | — |

## 附录 B：关键参数

| 参数 | 值 | 位置 |
|---|---|---|
| 收包缓冲 | LAN 128、WAN 512（正式版 1024）× 2 KB | `hw/common.py` `ETH_NBUFS`、`--wan-nbufs` |
| 帧 FIFO | LAN 16 KB、WAN 32 KB | `hw/common.py` `ETH_RX_FIFO_WORDS` |
| 发包分散聚集 | 每帧 ≤ 8 段 | `hw/ethdma.py` |
| AEAD 描述符队列 | 16 项（可边跑边补）；固件每步 ≤ 48 段 | `hw/crypto/realign.py`、`proxy_lwip.c` |
| NAT 硬件流表 | 512 项直接映射，一条连接占 2 项 | `hw/natfast.py` |
| 硬件槽位空闲让出 | 2 s | `tcp_nat.c` `HW_IDLE_MS` |
| NAT 超时 | SYN 30 s / 已建立 30 min / 关闭 10 s | `tcp_nat.c` |
| NAT 端口段 | 16384–49151 | `tcp_nat.c` |
| 代理连接空闲 / 让位 | 300 s / 30 s | `proxy_lwip.c` |
| 接纳预留（TCP / UDP） | 1 MB / 768 KB | `proxy_lwip.c`、`udp_proxy.c` |
| TCP 接收窗口 / 发送缓冲 | 初始 44 × MSS / 64 × MSS，代理连接自动加大到 ≤ 2 MB（共 5 MB / 3 MB） | `lwipopts.h`、`proxy_lwip.c` |
| DNS 地址 → 域名记录 | 1024 条 | `dnsrelay.c` |
| 控制台缓冲 | 32 KB | `main.c` |
| PHY 链路检查 | 每 10 s，约 0.9 ms | `main.c` |
