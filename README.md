# FPGAProxy：FPGA 硬件加速的 RISC-V 透明代理路由器

> 设计白皮书：[docs/WHITEPAPER.md](docs/WHITEPAPER.md)（SoC、固件、数据通路、验证与性能的完整说明）。

在 [Colorlight i9plus v6.1](https://github.com/wuxx/Colorlight-FPGA-Projects/blob/master/colorlight_i9plus_v6.1.md)
（XC7A50T + 8 MB SDR SDRAM + 2×千兆 RGMII）上，用 LiteX 搭一颗 RISC-V SoC，
再加 FPGA 加密加速，做一个 **类 mihomo 的透明代理路由器**：LAN 设备的 TCP 和 UDP 流量被透明拦截、
按规则（域名/IP）分流，走可插拔的代理协议（Shadowsocks AEAD / 2022、VMess、SOCKS5、HTTP）或直连；
ping 和其他 IP 协议（GRE/ESP 等）走 NAT——LAN 的 IPv4 流量全部经过它。

两条路线都在仓库里：

| | 裸机代理路由（主线） | Linux 软路由（备选） |
|---|---|---|
| CPU | VexiiRiscv RV32IMC（M 模式，写回 L1） | VexRiscv-SMP RV32IMAC + MMU |
| 软件 | lwIP + proxy-core 固件，约 130 KB | Linux 6.12 + BusyBox + nftables |
| 8 MB 内存 | TCP 连接与 UDP 流共用约 7 MB 堆，按剩余内存动态接纳（仿真实测 2000 条并发代理连接） | **仿真实测 OOM**（内核 3.1 MB + rootfs 2.8 MB 常驻） |
| 状态 | **真板日常使用**（比特流和固件在 SPI Flash 里，上电约 8 s 可用）+ 仿真端到端（真实 ssserver / sing-box） | 需要外接内存（扩展口接 SDRAM/HyperRAM）才能用 |

> 裸机版是作者家里每天在用的路由器：WAN 接光猫，LAN 接家用路由器（或直接接电脑），代理走机场节点（ss + simple-obfs）、
> 自建 VPS（SS 2022）和 Trojan 节点，规则由 Surge 配置生成（与 Surge 的判定逐条核对，见「从 Surge 配置生成」）。
> 局域网实测（50 MiB，107.5 MHz）：Shadowsocks 下载 256–296、上传 328–353 Mbit/s，直连 NAT 544–670 Mbit/s；
> 真实代理流量的瓶颈是机场线路（70–160 Mbit/s），不在板子上。当前 Flash 版（110 MHz，RSA 引擎 + 硬件看门狗）：
> Trojan 单连接 217–230 Mbit/s（CPU 到顶），软复位 6–7 s 恢复。

## 硬件：SoC

```
                 ┌──────────────────────────── XC7A50T @100 MHz ────────────────────────────┐
  CH347 UART ────┤ UART  Timer  CLINT  PLIC   LED   SPI Flash(x1, 映射内存)                   │
                 │                                                                         │
                 │  VexiiRiscv RV32IMC ── L1 I$ 16K/4路 + D$ 16K/4路(写回) ── L2 64K ── RMW ─┼── SDRAM 8MB
                 │   BTB / GShare / RAS        │ 一致性 DMA 口（AXI4，32 位）               │  (32-bit SDR,
                 │                             │                                           │   无 DQM)
                 │      ┌──────────────────────┴──── AXI 仲裁（64 字节突发）──────┐         │
                 │  以太网 DMA ×2      ChaCha20-Poly1305 引擎  AES-GCM 引擎   DMA 拷贝引擎     │
                 │  (+TSO)             X25519 引擎（CSR，15 个 DSP 脉动乘法）   XADC 温度监控   │
                 │  (收：零拷贝+校验和；(一次命令完成整个 AEAD) (AES-128/256) (任意对齐 memcpy) │
                 │   发：分散聚集+插校验和)  （加密引擎：任意字节对齐，源可以是分散的 pbuf 链）│
                 │   │  NAT 快路径：流表命中的 TCP 帧在两个 MAC 之间直接转发，不经过 CPU       │
                 │  LiteEth MAC 内核 ── RGMII PHY0 (LAN)   LiteEth MAC 内核 ── RGMII PHY1 (WAN) │
                 └─────────────────────────────────────────────────────────────────────────┘
```

载荷数据全程不经过 CPU 缓存：以太网 DMA 收进内存 → 加密引擎直接从收到的 pbuf 链分散读、写进发送缓冲
→ 以太网 DMA 发出，CPU 只处理协议头和调度；直连 NAT 的 TCP 连接建立后连 CPU 也不经过。所有加速器都是 AXI 突发主设备（每次一整个 64 字节 L2 行），直接挂在
VexiiRiscv 的一致性 DMA 口上，不需要刷缓存。

* **板子的 SDRAM 数据掩码 DQM 接地**，不能按字节写，而 VexiiRiscv 的内存总线确实会发出部分写。
  所以 CPU 内存口经过 LiteDRAM 的读-改-写（RMW）前端：部分写先读原字、合并、再整字写回。
  仿真里 `memguard` 统计总线上的部分写次数和最终到达 SDRAM 的部分写次数（必须为 0，实测为 0）。
* **以太网 DMA**（`hw/ethdma.py`）替换 LiteEth 的 SRAM 槽位接口：
  * 收：CPU 预先给引擎 128 个 2 KB 缓冲区；帧直接写进缓冲区（前面留 2 字节，使 IP 头 4 字节对齐），
    同时算出从第 14 字节起的一补和，固件加上伪首部即可校验 TCP/UDP（lwIP 的软件校验关闭）。
    缓冲区以自定义 pbuf 的形式**零拷贝**借给 lwIP，释放时还给引擎；引擎可用缓冲区不足时改为拷贝，
    lwIP 持有 pbuf 不会把接收饿死。8 KB 帧 FIFO 吸收突发，出错/溢出的帧整帧丢弃。
  * 发：分散聚集（每帧最多 8 段、任意字节对齐，直接从 lwIP 的 pbuf 链读），2 槽存储转发缓冲，
    硬件计算并插入 TCP/UDP 校验和（软件只填伪首部和）。
  * **TSO**：一个大 TCP 段的每一帧都用同一个头部模板，引擎逐帧改写 IP 总长、IP ID、TCP 序号和 FIN/PSH，
    并重算 IP 校验和、补上每帧的 TCP 长度。驱动每帧只剩两三次 CSR 写，发送路径的 CPU 开销减半（0.61 → 0.27 周期/字节）。
  * 收包缓冲和 FIFO 按 MAC 配置：LAN 128 个缓冲 + 16 KB 帧 FIFO；WAN 512 个（正式版 `--wan-nbufs=1024`）
    + 32 KB。WAN 上游会以千兆线速成串突发（Wi-Fi 聚合帧一次最多约 64 帧）。深度大于 128 的索引 FIFO 放进 block RAM。
  * 每个 DMA 主设备轮换两个 AXI ID，因此同时有 2 个突发在途。VexiiRiscv 的 DMA 桥同一个 ID 只放行一个突发，
    原来每个 64 字节突发都要等上一个的响应，RX 写内存的速度刚好只够千兆线速。
* **加密引擎**有两个版本：`hw/crypto/chacha20poly1305.py`（带 8 KB 缓冲区，CPU 搬数据；给没有 DMA 口的
  VexRiscv）和 `hw/crypto/chacha20poly1305_dma.py`（DMA：AXI 突发读预取、写 FIFO、密钥流双缓冲、
  末尾字节掩码；"一次性"模式一条命令完成 INIT + 加/解密 + 求标签）。两者都对照 RFC 8439 测试向量和
  随机长度/分段/随机总线延迟逐字节验证。ChaCha 密钥流双缓冲（锁存当前块后立刻算下一块）；Poly1305 的进位
  从 7 拍串行链改成两轮并行进位，每 16 字节块 11 周期；加法器标 `use_dsp`，由 Vivado 放进 DSP。
  `--no-chacha` 去掉 DMA 版 ChaCha 引擎（约 5.7k LUT、50 个 DSP），固件自动改用软件 ChaCha；
  只用 AES-GCM 的配置（aes-128-gcm、2022-blake3-aes-128-gcm 等）不受影响。
* **AES-GCM 引擎**（`hw/crypto/aesgcm.py`、`aesgcm_dma.py`）：与 ChaCha20-Poly1305 引擎同样的命令模型和
  DMA 前端（INIT / AAD / UPDATE / FINAL，一次性模式）。AES 迭代实现，每周期一轮，轮密钥边算边用
  （AES-128 11 周期/块，AES-256 15 周期/块）；GHASH 每周期处理 8 位（16 周期/块），与下一块的读入重叠。
  用于 Shadowsocks aes-128/256-gcm、SS 2022 的 aes 系列和 VMess aes-128-gcm。对照纯 Python 参考实现
  （`ref_aes.py`，它本身对照 FIPS-197 和 `cryptography` 库的向量）做随机长度/分段/总线延迟测试。
* **加密引擎的 DMA 前端**（`hw/crypto/realign.py`）：源、目的地址任意字节对齐（读端按字节打包成连续
  的字流，写端移位并生成首尾字节选通，目的地址前后的字节不动），UPDATE 的源还可以是**描述符队列**
  （CSR `sg_addr` / `sg_len` 入队，16 项，命令运行中可继续补充；控制位 7），每段任意地址、任意长度，
  跨段预取。固件把 lwIP 收到的 pbuf 链直接作为描述符交给引擎（`pc_aead_sg_begin()`），不再先把
  密文/明文拼到连续缓冲区里。
* **NAT 快路径**（`hw/natfast.py`）：接在两个 MAC 的收包 FIFO 和收 DMA 之间。帧头先缓冲 13 个字，
  IPv4/TCP（无选项、非分片、TTL>1、不带 SYN/FIN/RST、目的 MAC 是本机）按五元组哈希查 512 项流表
  （BRAM）；命中则改写 MAC、TTL、地址/端口，按 RFC 1624 增量更新 IP/TCP 校验和（差值由 CPU 预先算好
  写进表项），通过包仲裁器直接从对面 MAC 发出（与那个口的发送 DMA 按帧轮流），每项带 TCP 载荷字节
  计数（固件据此判断活跃）；不命中的帧原样交给 CPU。流表由固件的 TCP NAT（见下）在连接建立后写入。
* **DMA 拷贝引擎**（`hw/dmacopy.py`）：任意源/目的对齐的 memcpy，约 0.35–0.45 周期/字节；固件的
  `memcpy` 对 ≥128 字节的内存间拷贝自动使用它。
* **X25519 引擎**（`hw/crypto/x25519.py`）：15 个 17 位肢，乘法是 15 个 DSP 的脉动链，后接进位 / 折叠
  （2^255 = 19）流水级；寄存器堆 512×17 用一块 RAMB18；Montgomery 阶梯由微码执行，按标量位映射槽号完成交换，
  恒定时间。一次标量乘固定 272869 周期，100 MHz 下 2.8 ms，软件实现要 65 ms，快 23 倍。固件开机先跑 RFC 7748
  向量和软件对拍做自检，通过后 `pc_x25519()` 才改走硬件（`/version` 里有 `x25519` 字段）。
* **SHA-256 压缩引擎**（`hw/crypto/sha256.py`，可选，构建时加 `--sha256`）：每拍一轮，一块 65 拍
  （软件约 5961 周期，仿真里固件实测 878 周期/块，含 CSR 装载）；状态和消息字移位装入，最后的加法由软件做。
  只多约 360 个 LUT，但 107.5 MHz 下带上它的 SoC 时序不收敛：27 种实现（布局、opt、布线后 phys_opt、
  增量、综合选项）最好 WNS −0.063 ns，最差路径都在 CPU 内。所以**生产比特流不带**。
  固件开机检测到它就做自检并改走硬件（`/version` 的 `sha256` 字段），否则用软件。
  仿真里 VLESS 1 MB 下载 / 上传（含握手）的总周期少 5.4% / 11.8%。
* **RSA 模幂引擎**（`hw/crypto/rsa.py`，`--rsa-npe` 设处理单元数，默认 32；`--no-rsa` 去掉）：给 Trojan 的证书链和
  CertificateVerify 验签（公钥运算，指数不超过 32 位，模数最长 4096 位）。
  * Montgomery CIOS 乘法跑在 P 个处理单元的脉动阵列上，每个单元 2 个 DSP（a·b_j + t_j、m·ñ_j），17 位肢。
    模数按 Orup 缩放成 Ñ = n'·N ≡ −1 (mod 2^17)，商位 m 就是部分和的低 17 位，不需要额外的乘法。
  * 8 个 256×17 的操作数槽放在一块 RAMB36；指数运算（从高位起平方-乘）由状态机完成，CPU 只发 4 条命令。
  * 一次乘法 (s/P)·max(s+1, 8P+3) 周期（s 为肢数，2048 位 s=128，4096 位 s=256）。P·8 ≥ s 以后不再随 P 变快：
    2048 位用 16 个单元和 64 个单元都是约 1040 周期；P=32 正好让 4096 位跑满（约 2060 周期）。
    再快只能缩短单元的流水（8 拍），所以没有往上加单元。`hw/crypto/test_rsa.py` 对照 Python 模型和 `pow()`。
  * 固件 `rsa_hw.c`：R² mod n 也由引擎算（2R mod n 在 Montgomery 域里取 17s 次幂，得 2^(17s)·R = R²），按模数缓存 4 条；
    最后由软件再约减一次。开机用随机 2048/4096 位模数和软件对拍自检，通过后公钥运算才改走引擎；
    `/version` 的 `rsa` 字段有自检耗时（引擎 / 软件）、运算次数和 R² 缓存命中。等引擎期间照常暂存收到的帧。
    仿真里 1024 位公钥运算 465 µs，软件 6708 µs（含 R² 和软件约减，模数越长差距越大）。
* **网口交叉开关**（`hw/ethdma.py` `PortSwap`，CSR `ethswap`）：两个 PHY 的 MAC 核（sys 时钟一侧）与
  两套 DMA 之间的 2×2 开关。ethdma0 永远是 LAN、ethdma1 永远是 WAN（两者的缓冲数、FIFO 大小和 NAT 快路径的方向都不同），
  开关决定哪个 PHY 接在哪套 DMA 后面，所以网线怎么插都是满性能。由固件设置（见固件一节的「网口角色」），
  `--no-port-swap` 去掉。单测 `hw/test_portswap.py`。
* **状态灯**（`common.add_status_leds`，CSR `statled`）：大猪蹄子 XI050B4 底板上的 4 颗蓝灯和两个 RJ45 的绿/黄灯
  （引脚见 `hw/i9plus_platform.py`，来自厂商例程 [BigPig-Bro/xilinx](https://github.com/BigPig-Bro/xilinx)，低电平点亮）。
  PHY 自己的 LED 脚没有引出，灯由固件按 MDIO 链路状态和帧计数每 100 ms 刷新。同一选项下还有底板的 4 个按键
  （`add_keys`，CSR `keys`，两级同步，固件消抖）。别的底板用 `--no-status-leds` 去掉。
* **DMA 总线交织**：10 个 DMA 主设备（两口收发、两个加密引擎的读写、拷贝引擎）经 LiteX `AXIArbiter` 的
  interleave 模式共享一致性 DMA 口。AR/AW 按请求仲裁，响应按 ID 送回，不必等一个主设备的请求全部返回才换下一个。
* **温度监控**：XADC（`S7SystemMonitor`），ADCCLK 分频按系统时钟计算（≤ 26 MHz）。
* 时序：各 DMA 主设备的 AR/AW 都由寄存器驱动（命令先锁存再上总线，没有穿过 AXI 仲裁器的组合路径）；
  Poly1305 的系数先打一拍再进 DSP 乘法，5 路乘积求和分两级流水（每 16 字节块 15 周期）；AES-GCM 的
  密钥流启动信号也先打一拍再去驱动 S 盒 BRAM 地址。
* 每个加速器都有 Migen 单元测试（随机总线延迟的 AXI 存储模型 + 突发规则检查 + 逐字节比对）：
  `hw/test_ethdma.py`、`hw/test_dmacopy.py`、`hw/test_natfast.py`（各类帧 × 随机间隔/背压/流表改写，
  逐字节对照 Python 参考的改写结果和计数）、`hw/crypto/test_chacha20poly1305_dma.py`、
  `hw/crypto/test_aesgcm_dma.py`（随机源/目的/AAD 字节偏移、AAD 0–599 字节、原地操作、随机切成 1–16 段的分散源，
  检查目的地址前后字节不被改写）。

Vivado 2022.2 实现结果（xc7a50tfgg484-1，时序满足）：

| 配置 | LUT | FF | BRAM | DSP | WNS |
|---|---|---|---|---|---|
| VexRiscv-SMP + 缓冲引擎（Linux 版） | 12061 (37%) | 10067 | 60/75 | 24 | +0.19 ns |
| VexiiRiscv + 以太网 DMA + 加密 DMA + 拷贝引擎 | 17302 (53%) | 17557 | 56.5/75 | 24 | +0.24 ns |
| 上一行 + AES-GCM 引擎 | 20849 (64%) | 19679 | 61.5/75 | 24 | +0.004 ns |
| 上一行 + SPI Flash 主控（固件擦写 Flash） | 21877 (67%) | 19882 | 61.5/75 | 24 | +0.085 ns |
| + TSO、WAN 1024 缓冲、DMA 交织、X25519、DSP 化加法、XADC（100 MHz 串口版） | 27865 (85.5%) | 22718 | 73.5/75 | 75 | +0.094 ns |
| **同上，107.5 MHz**（place 策略 `AltSpreadLogic_medium`） | 27303 (83.8%) | 22765 | 74/75 | 75 | +0.008 ns |
| 同上 + SHA-256 引擎（`--sha256`，未采用） | 27665 (84.9%) | — | 74/75 | 75 | −0.063 ns |
| 107.5 MHz + 网口交叉开关（place 策略 `Explore`） | 27020 (82.9%) | 22620 | 74/75 | 75 | +0.088 ns |
| **上一行 + 状态灯 + 按键**（`AltSpreadLogic_low` + 布线后优化，采用） | 27454 (84.2%) | 22672 | 74/75 | 75 | +0.004 ns |
| 上一行 + SHA-256 引擎（8 种策略最好） | — | — | 74/75 | 75 | −0.257 ns |
| 状态灯版 + RSA 引擎（32 单元）、去掉 ChaCha 引擎（`--no-chacha`，`AltSpreadLogic_high`） | 24172 (74.2%) | 24565 | 73.5/75 | 88 | +0.080 ns |
| **上一行 + 硬件看门狗 + CRG 复位展宽，110 MHz**（`Explore`，**当前 Flash 版**） | 24265 (74.4%) | 24716 | 73.5/75 | 88 | +0.040 ns |

AES 引擎的 S 盒地址来自寄存器，Vivado 把其中一部分放进了 BRAM（+5 块）。最差路径一直在 VexiiRiscv 内部：
late-ALU 的分支判定经 PC 重定向，连到 BTB、GShare 和取指 RAM 的地址，共 14–16 级，约 2/3 是布线；与各加速器无关。
带 ChaCha 引擎时 110 MHz 试了 8 种布局策略都不收敛（最好 −0.18 ns），107.5 MHz 只有一种收敛。去掉 ChaCha 引擎
（`--no-chacha`）后 110 MHz 能收敛：10 种布局里 3 种，`Explore` 最好（WNS +0.040 / WHS +0.020 ns）。

> **LiteX MMCM 的坑**：求解器只要求每个输出频率误差在 1% 以内，sys 时钟和 SDRAM 时钟可能落到不同的分频上。
> 例如请求 107.69 MHz 时，得到 sys 107.30、SDRAM 108.52 MHz，比特流起不来。`hw/i9plus_router.py` 的 `_CRG`
> 把 200 MHz IDELAY 时钟放在唯一能小数分频的 CLKOUT0 上，sys 和 SDRAM 时钟共用同一个整数分频，并在生成时断言这一点。

## 固件：裸机代理路由（`sw/baremetal/router`）

* **lwIP 2.2.1**（NO_SYS），18 个补丁（`sw/baremetal/lwip-patches/`）：
  * 0001–0005（透明拦截、索引、零拷贝）：
    * LAN 口进来的**任意目的地址** TCP 都可以在本机终结，原始目的地址就是新 pcb 的本地地址（用于走代理、或要嗅探 SNI/Host 的连接）；
    * 其他主机的 UDP 交给一个"兜底" UDP pcb（UDP/53 仍由 DNS 中继处理）；
    * 连接按四元组建哈希索引（含 TIME-WAIT），上千条连接时建连开销不随连接数增长；
    * 零拷贝 `tcp_write_ref`。
  * 0006–0007：每个 pcb 单独的接收窗口上限（代理按 RTT 和吞吐自动把窗口加大：接收按 RTT 给 1–2 MB、合计 5 MB，发送缓冲最多 2 MB、合计 3 MB）；
    GSO 段不做 IP 分片。
  * 0008：**按对端 SACK 恢复丢包**。原来的 Reno 一窗丢多个包就只能等超时，然后整窗重发；而且 macOS 的重复 ACK
    会缩窗口，根本不触发快速重传。现在按帧补发空洞（≤ 1 个 MSS，拷进新 pbuf，不受 TX 队列引用影响），
    部分确认按 NewReno 处理，并检测"补发的段又丢了"。
  * 0009–0011：乱序队列线性化：
    * 和队尾连续的段直接合并；
    * 记住队尾和上次插入的位置，重传按序号递增到达时几乎 O(1)；
    * 补上空洞后按段边界逐段交付，不再整链重写 `tot_len`。
    2 MB 窗口被丢包切成几百个洞时，原来 WAN 一步要 7–15 ms，又引发更多收包溢出。
  * 0012：路由器作为发送方时的丢包检测：
    * 接收端 SACK 了新数据就算重复 ACK（RFC 6675），原来要等整个 11 帧的 GSO 段都被覆盖；
    * Linux 接收端每个 ACK 都把窗口调大，所以「窗口不变」那条规则也从来不成立，结果只能等超时；
    * 在途不足 4 帧时做 Early Retransmit（RFC 5827）；
    * 恢复期间的窗口按帧增长。
    * 仿真里 2% 丢包的 1 MB 传输从 320–584 ms 回到 31–41 ms。
  * 0013：Tail Loss Probe（RFC 8985 第 7 节的简化版）：
    * 一轮的最后几帧丢了时没有重复 ACK，原来只能等重传超时。新连接的 RTT 估计从 3 s 起步，
      第一次超时约 2 s，所以短响应（网页小文件、API）一丢尾巴就卡 2 s；
    * 累计 ACK 在 PTO（2 × SRTT，至少 50 ms；在途只有一帧时再加 40 ms 延迟 ACK）内不动，就重发最后一帧的数据
      （带 FIN 的照带；单独的 FIN 连同它前面的数据一起发），每轮只发一次；
    * 恢复期内也发（lwIP 没有 RACK：空洞补完、尾巴也丢了的情况原来同样等超时）；
    * 毫秒级 SRTT 借用 lwIP 已有的 RTT 采样点（lwIP 自己的单位是 100 ms 一格）；`TCP_TLP=0` 关闭。
  * 0014–0015：pcb 链表 O(1) 摘除，TCP 定时器分片。
  * 0016：收回窗口时不把已经通告的右边界往回移；超出窗口的乱序队列丢掉重收，不再触发断言。
  * 0017：**拥塞控制**（`core/tcp_cc.c`），每条连接可选 CUBIC（RFC 9438 + HyStart++）或 BBR v1：
    * 都带 RACK 丢包检测（RFC 8985）和 pacing；在途满 8 帧（或早期丢过包）才分配状态，对端没有 SACK 时仍用 lwIP 的 NewReno；
    * 发往服务器的方向用 BBR（`REMOTE_CC`），局域网侧仍是 NewReno；
    * 模拟链路（`test_tcpcc.c`）上传，80 ms / 50 Mbit/s，NewReno / CUBIC / BBR：无丢包 33 / 46 / 44 Mbit/s，
      0.1% 丢包 6.4 / 13.8 / 44，1% 丢包 2.1 / 4.4 / 43；
    * 真实线路（RTT 77 ms，经代理上传，同一固件交替测，两次的中位数）：3.6 / 12 / 20 和 4.0 / 38 / 45 Mbit/s。
    * 接收窗口不是越大越好：同一条线路上限 1 / 2 / 3 MB 下载 66 / 62 / 25 Mbit/s，RTT 188 ms 时 20 / 28 / 17（每档 6–7 轮，
      波动大）：服务器慢启动一直加速到窗口上限，冲过线路缓冲就成批丢包。所以上限按 RTT 取 1–2 MB（11 KB/ms）。
  * 0018：内存不足时，窗口已加大的连接先拒收乱序段、再拒收客户端没取走的数据，给新连接留约 1 MB。
* **proxy-core**（`sw/proxy/core`，与 Linux 版共用的可移植 C 库）：
  * 可插拔协议接口 `pc_proto.h`：协议只是编解码器，不做 I/O、**不持有数据缓冲区**（会话几百字节）；
    下行按"步"在调用方的缓冲区里就地解码，会话可快照/恢复（发送队列满时撤销一次编解码）。
  * 协议插件，均与真实服务端（shadowsocks-rust 1.25、sing-box 1.12）实测互通：

    | `type` | 加密 / 说明 | TCP | UDP |
    |---|---|---|---|
    | `ss` | chacha20-ietf-poly1305、aes-128-gcm、aes-256-gcm；`plugin: obfs`（simple-obfs http） | ✓ | ✓（UDP 中继） |
    | `ss` | 2022-blake3-aes-128-gcm / aes-256-gcm / chacha20-poly1305（单用户） | ✓ | ✓ |
    | `vmess` | AEAD 头（alterId 0）；cipher auto / aes-128-gcm / chacha20-poly1305 / none / zero | ✓ | ✓（走 TCP 流） |
    | `vless` | REALITY（TLS 1.3，`flow` 为空或 `xtls-rprx-vision`）：握手的 X25519 在引擎上，记录层 AES-128/256-GCM、ChaCha20-Poly1305 走 AEAD 引擎；Vision 内层是 TLS 1.3 时握手后直接转发 | ✓ | — |
    | `trojan` | TLS 1.3（X25519；AES-128/256-GCM、ChaCha20-Poly1305 走 AEAD 引擎）；服务端 RSA 证书按内置根证书校验证书链 + 域名 + 有效期，或 `fingerprint` 钉证书、`skip-cert-verify` | ✓ | — |
    | `socks5` | 可选用户名密码 | ✓ | — |
    | `http` | CONNECT，可选 Basic 认证 | ✓ | — |

    VMess 和 SS 2022 带时间戳：固件用 SNTP 对时（`ntp-server`，默认 pool.ntp.org），对时前不建这两种会话。
  * **VLESS + REALITY**（`proto_vless.c`）：自带 TLS 1.3 客户端。
    * ClientHello 仿 Chrome：GREASE、扩展顺序随机、ECH GREASE、X25519 密钥交换。
    * REALITY 认证放在 session id 里：AES-256-GCM 封装版本、时间和 short id，密钥由 X25519 与服务端公钥协商、再经 HKDF 得到。
    * 服务端证书只认 REALITY 的 ed25519 证书：签名位是 HMAC-SHA512(AuthKey, 公钥)；被转给真网站（密钥不对、被探测）时校验失败、断开。
    * 加密套件跟随服务端模仿的真网站：TLS_AES_128_GCM_SHA256 / TLS_AES_256_GCM_SHA384 / TLS_CHACHA20_POLY1305_SHA256 都支持。
    * 每条连接 3 次 X25519 都在引擎上（每次约 2.6 ms，软件要 60 ms）。
      * 其中 2 次由主循环提前算好：引擎异步计算，主循环每轮只读一次忙标志，照常转发。
      * 建连时只剩与服务端临时公钥那一次，这次计算期间照常收包。
    * 握手的其余部分：HMAC 密钥状态复用，ClientHello 等服务端选定哈希后只算一种，REALITY session id 的 AES-256-GCM（AAD 是整个 ClientHello）走引擎。
    * **XTLS Vision**（`flow: xtls-rprx-vision`），规则与 sing-box / Xray-core 逐字节一致：
      * 请求的 addons 带 flow；每个方向的头几个包装进填充帧：首帧带 UUID，之后每帧是命令、内容长度、填充长度、内容、填充。
        内层握手的小包补到 900–1399 字节，其余填 0–255 字节，用来隐藏内层 TLS 握手的长度特征。
      * 从回来的 ServerHello 判断内层是不是 TLS 1.3（supported_versions、加密套件不是 CCM_8）。
        是的话，该方向第一个应用数据记录用命令 2（direct）发出，之后这个方向的字节直接写到 TCP 上，不再套 REALITY 记录。
        这些字节本来就是 TLS 密文；固件里这条连接改走直通路径，完全不经 AEAD。
      * 内层不是 TLS 1.3（明文、TLS 1.2）时，填充几个包后用命令 1 结束，之后按普通 VLESS 走。
      * 统计行 `vless vision: N connections went direct (raw) upstream, M downstream`。
    * 不支持：UDP。
  * **Trojan**（`proto_trojan.c`，TLS 1.3 部分与 VLESS 共用 `pc_tls13.h`）：
    * 首个应用数据是 hex(SHA-224(密码)) CRLF、命令 1、目标地址、CRLF，之后就是净荷；服务端没有应答头。
    * ClientHello：X25519 密钥交换，签名算法 rsa_pss_rsae_sha256/384/512 与 rsa_pkcs1；`sni` 默认是服务器域名（IP 地址时不发），
      `alpn` 默认不发（和 Surge、sing-box 一致：与网站共用 443 的服务端见到 h2 / http/1.1 会把连接交给网站）。
    * 证书（`pc_x509.c`，`pc_rsa.c`：Montgomery 模幂，最长 4096 位）：
      * 默认按服务端发来的顺序逐张验签，直到某张就是、或由内置根证书签发；每张都查有效期，CA 要有 basicConstraints CA，
        叶子证书按 subjectAltName（DNS、单层通配符、IPv4）比对服务器名。需要先对时。
      * 内置根证书（`pc_roots.c`，由 `scripts/mkroots.py` 从 macOS 系统根证书生成）：ISRG Root X1、GlobalSign R3、USERTrust RSA、
        DigiCert Global Root CA / G2、GTS Root R1，全是 RSA。
      * 验过的链按 SHA-256(服务器名, 证书链) 缓存 8 条，到最早过期的那张为止；同一服务器之后的连接只验 CertificateVerify。
      * `fingerprint: <叶子证书 DER 的 SHA-256>` 只比对指纹（不查名字和有效期，不用等对时）；`skip-cert-verify: true` 完全不查。
      * CertificateVerify 用叶子证书的 RSA 公钥按 RSA-PSS 验证。
      * 公钥运算有 RSA 引擎时走引擎（见硬件一节），否则用软件 Montgomery 模幂。
    * 统计：`/version` 的 `trojan`（握手数、验证过的链、缓存命中）；握手失败的原因打在串口（`proxy: trojan: ...`）。
    * 不支持：ECDSA 证书、UDP、ws/grpc 传输、HelloRetryRequest（服务端不接受 X25519 时）。
  * 密码学：ChaCha20-Poly1305、AES-GCM（软件 / FPGA 引擎，自动选择）、X25519（软件 / FPGA 引擎）、SHA-1/256/384/512、HMAC/HKDF、TLS 1.3 密钥派生、BLAKE3、
    SHAKE128、XChaCha20（HChaCha20）、MD5、CRC32、FNV-1a，全部对照公开向量或 Python 参考实现测试。
  * mihomo 风格 YAML 子集配置、规则（DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / MATCH →
    代理名 / DIRECT / REJECT）、**TLS SNI / HTTP Host 嗅探**（按域名发给代理服务器，避开本地 DNS 污染）。
* **分组与健康检查**（`probe.c`）：`select` / `url-test` / `fallback`。每轮检查 url-test / fallback 能选到的
  出站，同时最多 4 个。检查方式：经协议编码发出 `GET <url>`，以收到第一个字节计延迟。url-test 选最快且活着的
  （当前成员差距在 `tolerance` 内就不换），fallback 选第一个活着的。检查时机：WAN 起来 5 s 后、每个 `interval`、
  换配置后、代理连接失败时。机场节点的域名共用一次 DNS 查询，每 10 分钟重查。
* **代理链**（mihomo 的 `dialer-proxy`，也认 Surge 的 `underlying-proxy`；一层，只支持 TCP）：
  * 链式出口的连接先经 lwIP 回环（127.0.0.1:7893）交给自己；
  * 那边接受的"中转连接"按本地端口找到原连接，经 dialer（出口或分组的当前选择）连到链式代理的服务器，
    域名交给中转节点去解析；
  * 两段各有自己的协议会话，流控和撤销逻辑照常复用。
  * 典型用法：AI 服务走"机场日本节点 → 日本家宽 ss"出口。
* **温控**（`thermal.c`）：每 50 ms 读 XADC 结温，限值 `thermal-limit`（默认 80 °C）：
  * 到限值后 CPU 按 50% 占空（WFI 睡眠）；
  * 超过限值 5 °C 时降到 20%，并带 5 °C 迟滞；
  * 硬件 NAT 快路径不受影响。
* LAN：192.168.10.1/24，DHCP 服务（.100–.199，租期 12 h，到期回收；同一 MAC 总拿到同一个地址：先按它要的、
  再按 MAC 哈希选槽，所以重启后设备一般还是原来的地址；处理 DECLINE / RELEASE，`GET /dhcp` 列出租约），
  DNS 中继（发往任意地址的 53 端口也会被劫持并以原地址应答）。
* WAN：DHCP 客户端，或配置里写静态地址。
* **指示灯**（`main.c` `led_tick`，每 100 ms）：
  * 核心板绿灯 D2：心跳（1 Hz，固件在跑）；
  * 蓝灯 LED0：联网——灭：两个口都没插线；快闪：正在判断哪个口接上游；慢闪：WAN 没拿到地址；常亮：已联网；
  * 蓝灯 LED1 / LED2：WAN / LAN 口（跟着对调走），链路通常亮，有流量时闪；
  * 蓝灯 LED3：代理，有代理连接时亮，代理在传数据时闪；
  * RJ45 绿灯：该口链路，有流量时闪；黄灯：千兆连接。
  * 流量包括经 CPU 的帧和硬件 NAT 快路径转发的帧。
  * 按键执行了一个动作时，4 颗蓝灯一起亮 0.3 s；切到全部直连时 LED3 灭。
* **按键**（`keys.c`，短按 < 1.5 s）：

  | 按键 | 短按 | 长按 |
  |---|---|---|
  | SW0 | 规则模式 ↔ 全部直连 | — |
  | SW1 | 主代理组（名为 PROXY 的 select 组，否则第一个 select 组）换下一个成员 | 回到第一个成员 |
  | SW2 | 重新判断哪个口接上游 | 手动对调两个口（之后不再自动判断，直到网线重插或再短按 SW2） |
  | SW3 | — | 按住 3 s 重启；**开机时按住**：安全模式，用内置的全直连配置（Flash 里的配置保留不动） |

  * 动作会打印在控制台（`keys: ...`），`GET /keys` 显示最近一次。
  * 安全模式下内置配置没有 `secret`，控制接口不需要口令（只在 LAN 上），可以直接 `PUT /configs` 写回正确的配置。
* **网口角色**（`portdet.c`）：两个口哪个接上游都行。
  * 开机时（以及运行中某个口的链路重新连上时），在 LAN 一侧每 2 s 发一个 DHCP DISCOVER（静态 WAN 时改为对网关的 ARP 探测）。
  * LAN 一侧有应答，说明线插反了：设交叉开关对调两个 PHY，WAN 重新开始 DHCP。
  * WAN 收到 DHCP OFFER（静态 WAN：网关回 ARP）即确认角色；两边 60 s 都没有上游应答时，按现状把 LAN 当 LAN。
  * 角色确认之前 LAN 的 DHCP 服务不应答，免得插反时给上游网络里的设备发地址。
  * 运行中 LAN 一侧出现别的 DHCP 服务器的应答，也会重新检测。
  * 结果见控制台 `ports:` 行和 `/version` 的 `ports` 字段。
  * WAN 有了地址而时间还没对上时立即重发 SNTP 请求（开机第一个请求在拿到 DHCP 地址之前，或插反时从错的口发出去了）。
  * PHY 链路改为每秒读一个 PHY 的状态寄存器（原来每 10 s 连读两个 PHY 的三个寄存器，MDIO 每读一次阻塞约 0.6 ms）。
* **UDP**（`udp_proxy.c`）：按 LAN 源端口建流，按规则分流——直连走 NAT（每个 LAN 端口一个 WAN 端口，
  全锥形）；`ss` 走服务器的 UDP 端口；`vmess` 每个（源，目的）一条 TCP 流、每个数据报一个 chunk。
  只有配置了 `udp: true` 的代理才转发 UDP（同 mihomo）。回包以 LAN 主机原来发往的地址为源。
* **域名规则也作用于 UDP 和非 TLS/HTTP 的 TCP**：DNS 中继记录应答里的 A 记录（地址→查询的域名，1024 条），
  没有 SNI/Host 时用它来匹配规则（发给代理的目标仍是 IP，同 mihomo 的 redir-host）。
* **直连 TCP 走 NAT**（`tcp_nat.c`）：在客户端的 SYN 上就能判定为 DIRECT 的连接（DNS 中继记录的域名
  唯一对应这个地址并按它匹配到 DIRECT，或没有域名但匹配到的规则排在所有域名规则之前）不再由 lwIP
  终结再重新发起，而是在 IP 层改写转发（独立 WAN 端口段 16384–49151，零拷贝，ICMP 差错映射回客户端）。
  SoC 有 NAT 快路径时，连接建立后把两个方向的映射写进硬件流表，之后的数据和 ACK 由硬件直接转发，
  只有 SYN/FIN/RST 还经过 CPU；连接关闭、超时或表项被占用时退回软件。要嗅探 SNI/Host 的连接仍走代理。
* **ping 和其他 IP 协议**（`nat_icmp.c`）：ICMP echo 做 NAT（按 ID 映射），LAN 主机能 ping 通外网；
  TCP/UDP/ICMP 以外的协议（GRE、ESP、SCTP…，即"VPN 穿透"）改写源地址直连，同一远端地址同一协议
  同时只给一台 LAN 主机用。
* **接管范围**：LAN 的 IPv4 流量全部经过路由器——TCP、UDP 按规则代理/直连/拒绝，DNS 劫持，ping 和其他
  协议直连 NAT。路由器不在 LAN 提供 IPv6，客户端只走 IPv4，没有绕过代理的 IPv6 通路。
* **连接数 / 内存**：没有固定的连接池。lwIP 的 pcb、报文段、缓冲和代理的连接记录、会话、UDP 流都从
  同一个分配器（16 KiB slab 的小块分级 + 大块首次适配、相邻合并）取内存，slab 全空就还给公共池，
  所以 TCP 和 UDP 按需互相腾挪。新连接/新 UDP 流在剩余内存高于预留时接纳，否则先淘汰空闲最久的
  （TCP 空闲 30 秒以上、UDP 10 秒以上），数据缓冲另有预留。每条代理连接常驻约 1 KB（记录 + 会话 +
  两个 pcb），约 7 MB 的堆在没有大流量缓冲时可容纳数千条；仿真实测 2000 条同时在线、0 失败。
  每条 TCP 连接只有约 200 字节记录 + 几百字节会话，不带数据缓冲区：收到的数据留在 lwIP 的 pbuf 里，
  另一侧发送队列能接收时才在一个共享暂存区里解码并复制过去，然后才 `tcp_recved()` 开窗——慢的一侧
  通过 TCP 窗口限住快的一侧。lwIP 堆或段池紧张时暂停（撤销本次编解码，稍后重试），不会断开连接；
  网卡接收缓冲区紧张时把滞留的数据从 DMA 缓冲区挪到堆上。主循环每次只处理有事件的连接。
  上千条连接同时建立或关闭时主循环也不会长时间卡住：lwIP 补丁让 pcb 摘除变成 O(1)（0014）、TCP 定时器分片（0015），
  收包、定时器和代理每轮各有时间预算，做不完的留到下一轮。仿真 1000 条并发（改前只应答 920 条，改后全部应答）：
  LAN/WAN 收包每步最长从 23/13 ms 降到不到 2 ms，定时器从 10 ms 降到约 2.5 ms，代理一轮各段（泵送、扫描、回收）合计不超过
  约 5.5 ms；RX 轮询间隔最长从 88 ms 降到 9 ms，那 9 ms 是开机健康检查里同步算的 X25519，等待期间照常暂存收到的帧。
  控制台统计行 `main loop, longest step` 和 `proxy pass, longest part` 给出每步、每段的最长耗时。

配置（`sw/baremetal/router/config.yaml`，编译进固件；也可以写到 SPI Flash 0xF00000，首行 `#i9cfg`）：

```yaml
#i9cfg
redir-port: 7892
proxies:
  - {name: hk, type: ss, server: 1.2.3.4, port: 8388, cipher: chacha20-ietf-poly1305, password: "xxx"}
rules:
  - DOMAIN-SUFFIX,cn,DIRECT
  - IP-CIDR,192.168.0.0/16,DIRECT
  - MATCH,hk
# 可选：静态 WAN
# wan-ip: 192.168.1.2/24
# wan-gateway: 192.168.1.1
# wan-dns: 192.168.1.1
```

### 添加代理服务器

1. 写一份配置（mihomo 风格的子集，首行必须是 `#i9cfg`）。`proxies:` 里每个服务器一行，`rules:` 决定哪些
   流量走哪个代理（按顺序匹配，`MATCH` 兜底）：

   ```yaml
   #i9cfg
   redir-port: 7892
   ntp-server: ntp.aliyun.com          # VMess / SS 2022 需要准确时间
   proxies:
     - {name: vps-ss, type: ss, server: 1.2.3.4, port: 57622, cipher: 2022-blake3-aes-128-gcm, password: "base64密钥", udp: true}
     - {name: vps-vm, type: vmess, server: 1.2.3.4, port: 38129, uuid: xxxxxxxx-..., alterId: 0, cipher: auto, udp: true}
     - {name: old-ss, type: ss, server: example.com, port: 8388, cipher: aes-128-gcm, password: "xxx"}
   rules:
     - IP-CIDR,192.168.0.0/16,DIRECT
     - DOMAIN-SUFFIX,cn,DIRECT
     - MATCH,vps-ss
   ```

   `udp: true` 的代理才转发 UDP；`server` 可以是域名（固件通过 WAN 的 DNS 解析）。
2. 先在任意一台 Linux 机器上验证（与固件同一份协议代码，走真实网络）：

   ```bash
   gcc -O2 -Isw/proxy/core -I<含 pc_hw_regs.h 的目录> -o pc_check sw/proxy/test/pc_check.c sw/proxy/core/*.c
   ./pc_check my.yaml vps-ss tcp www.gstatic.com 80 /generate_204   # 期望 HTTP/1.1 204
   ./pc_check my.yaml vps-ss dns 8.8.8.8 www.google.com             # UDP 转发
   ```
3. 写进板子：`scripts/board.sh config my.yaml`（写到 SPI Flash 0xF00000），重新上电，串口应显示
   `config: SPI flash` 和每个出站。也可以编译进固件：
   `make -C sw/baremetal/router BUILD_DIR=... CONFIG=my.yaml`。
4. 运行中修改（不用重启）：控制接口 `http://192.168.10.1:9090`（mihomo REST API 的子集，配置里
   `secret:` 作为 Bearer token）。新配置立即用于新连接（正在进行的连接保持原样），并由固件写回 SPI
   Flash（4 KiB 扇区擦除 + 页编程 + 回读校验，内容相同时不写），重启后仍然有效；`PUT /configs?save=false`
   只装进内存（试配置用）。同名分组沿用原来的选择：

   ```bash
   H="Authorization: Bearer <secret>"
   curl -H "$H" http://192.168.10.1:9090/configs/raw > my.yaml          # 当前配置
   curl -H "$H" -X PUT --data-binary @my.yaml http://192.168.10.1:9090/configs   # 替换（规则、代理、组）
   curl -H "$H" -X PUT -d '{"name":"vps-vmess"}' http://192.168.10.1:9090/proxies/PROXY   # 切换组成员
   curl -H "$H" http://192.168.10.1:9090/proxies/HK/delay                # 最近一次健康检查（并触发一轮）
   curl -H "$H" http://192.168.10.1:9090/thermal                         # 温度、VCCINT、节流状态
   curl -H "$H" http://192.168.10.1:9090/connections                     # 当前连接
   curl -H "$H" -X DELETE http://192.168.10.1:9090/connections           # 断开全部（让新规则作用于所有连接）
   curl -H "$H" http://192.168.10.1:9090/version                         # 运行时长、空闲堆、看门狗记录、各引擎自检
   curl -H "$H" -X POST http://192.168.10.1:9090/restart                 # 重启（BIOS 重新从 Flash 载入固件）
   curl -H "$H" http://192.168.10.1:9090/debug/console                   # 控制台输出（带时间戳：开机 32 KB + 最近 192 KB）
   curl -H "$H" http://192.168.10.1:9090/dhcp                            # DHCP 租约：地址、MAC、主机名、剩余秒数
   ```

   **看门狗**：固件出异常（TRAP）立即复位；主循环 8 秒没有走（死锁、等一个不结束的引擎）由定时器中断
   复位；比特流里还有 LiteX 硬件看门狗（主循环在走时由定时器中断喂，20 秒），CPU 卡在总线上、连中断都
   进不去时也能复位（`--no-watchdog` 去掉）。复位经 CRG 重启整个 SoC，BIOS 重新校准 SDRAM、从 Flash 载入固件，
   约 6 秒恢复，不用拔电。出事的位置（mcause、PC、mtval、ra、运行时长、空闲堆、连接数）记在主内存最后
   256 字节（BIOS 只写前 2 MiB，复位后还在），下次开机打在控制台，`/version` 的 `watchdog` 字段里有
   `resets`（上电以来的自动复位次数）和 `last`。`POST /debug/trap`、`/debug/hang`、`/debug/hwhang`（关中断）、
   `/debug/assert`（lwIP 断言）故意制造一次故障，用来在板上验证这条路径。

   **软复位的坑**：LiteX 把 `ctrl` 的 `soc_rst` 直接接到 CPU 的复位上，SoC 其余部分要等 MMCM 复位才复位。LiteX 用
   25 MHz 板载时钟采样 MMCM 的复位输入，1 个周期的 `soc_rst` 只有约 1/4 被采到；其余时候只有 CPU 重启，DMA 引擎还拿着
   复位前给它的 RX 缓冲，而固件按自己交出缓冲的顺序认帧，于是每帧都读错缓冲（全 0），ARP / DHCP 都不应答，要等每个
   缓冲环转完一圈（LAN 128、WAN 512 帧）、端口角色等满 60 s 才恢复；BIOS 做内存测试时 DMA 写进来还会让它停在 BIOS 里。
   修法两层：`_CRG` 把 `soc_rst` 的上升沿展宽成 16 个周期的 MMCM 复位（每次都能采到；看门狗的复位电平也不会再把
   MMCM 永远按在复位里）；固件（`main.c` `soc_reset`）复位前先把两片 PHY 按在复位里（不再有帧）、在 `ctrl_scratch`
   里留标记、刷缓存，开机第一件事查标记，还在就说明只复位了 CPU，再复位一次（旧比特流上也能用，`/version` 的
   `watchdog.cpuOnlyResets` 计数）。仿真 `sim_router.py --soc-rst-miss N` 模拟 MMCM 漏采。

### VLESS + REALITY 服务端

在 VPS 上装 Xray（或 sing-box），可以和已有的 Shadowsocks 共存（用另一个端口，一般用 443）：

1. 生成参数（Xray 自带命令）：
   * `xray uuid` 得到 UUID；
   * `xray x25519` 得到私钥和公钥（新版 Xray 把公钥那行叫 `Password`）；
   * `openssl rand -hex 8` 得到 short id。
2. 选一个伪装网站作为 `dest` / `serverNames`：境外、支持 TLS 1.3 + X25519 + HTTP/2、离 VPS 近，不要选 CDN 后面会被墙的。
   可以先用 `xray tls ping <域名>` 看它是否支持 TLS 1.3 和 X25519。
3. 服务端配置：

   ```json
   {"log": {"loglevel": "warning"},
    "inbounds": [{"listen": "0.0.0.0", "port": 443, "protocol": "vless",
      "settings": {"clients": [{"id": "<UUID>", "flow": "xtls-rprx-vision"}], "decryption": "none"},
      "streamSettings": {"network": "tcp", "security": "reality",
        "realitySettings": {"dest": "<伪装网站>:443", "serverNames": ["<伪装网站>"],
                            "privateKey": "<私钥>", "shortIds": ["<short id>"]}}}],
    "outbounds": [{"protocol": "freedom"}]}
   ```

   `flow` 用 `xtls-rprx-vision`（推荐：HTTPS 这类内层是 TLS 1.3 的流量握手后直接转发，路由器不再加解密），
   也可以为空（普通 VLESS）。两端必须一致：服务端按用户检查 flow，不一致就拒绝。
4. 路由器配置（mihomo 格式，Surge 没有 VLESS，要手写）：

   ```yaml
   - {name: vps-vless, type: vless, server: <VPS 地址>, port: 443, uuid: <UUID>, tls: true,
      flow: xtls-rprx-vision, servername: <伪装网站>, reality-opts: {public-key: <公钥>, short-id: <short id>}}
   ```

   * `client-fingerprint` 写不写都行：固件只有一种 Chrome 风格的 ClientHello。
   * 配置由 `surge_router.py` 生成时，把这一行放进 keep.json 的 `extra_proxies`：
     `{"vps-vless": {"line": "{name: vps-vless, ...}", "groups": ["PROXY", "AI"]}}`。
     重新生成时会保留它，并加进这些 select 分组。
   * 公钥或 short id 不对时，服务端会把连接转给伪装网站，固件校验证书失败后断开，不会把流量发给别人。

### 规则与规则数据库

规则按 mihomo 语义"第一条命中"，但不再逐条比较：精确域名、域名后缀、IP-CIDR 前缀分别建哈希索引，
匹配代价与规则条数无关（主机上 5 万条规则加载 37 ms、每次匹配 0.4 µs）。支持 `DOMAIN`、
`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`SRC-IP-CIDR`、`SRC-MAC`、`DST-PORT`、`NETWORK`、`GEOIP`、
`GEOSITE`、`RULE-SET`、`MATCH`，以及 `select` / `url-test` / `fallback` 型 `proxy-groups`（load-balance、relay
按 select 处理）；不认识的规则（AND/OR、PROCESS-NAME…）跳过并计数。

`SRC-MAC,aa:bb:cc:dd:ee:ff,DIRECT`（`-` 分隔也行）按设备的 MAC 分流，比 `SRC-IP-CIDR` 稳：地址变了也认得。
放在域名规则前面时，这台设备的 TCP 在 SYN 时就交给 NAT 直连，不经过代理。MAC 取自 ARP 表，没有时取
DHCP 租约；路由器后面的设备看到的是路由器的 MAC（家里的路由器要设成 AP / 桥接模式）。设备的 MAC 用
`GET /dhcp` 查。

内联规则放在内存里；大规则集（国家 IP 段、GEOSITE、rule-providers 的列表）放在 **SPI Flash** 里原地查找，
不占内存、不占 FPGA 逻辑：板上 16 MB Flash 只用了约 2.3 MB，0x800000 起 7 MB 给规则数据库。

```bash
scripts/mkruledb.py -o ruledb.bin --geoip cn=cn_cidr.txt --geosite cn=china_domains.txt --set ads=reject.txt
scripts/board.sh ruledb ruledb.bin           # 写到 Flash 0x800000
# 配置里：GEOIP,CN,DIRECT / GEOSITE,cn,DIRECT / RULE-SET,ads,REJECT（rule-providers 里声明 ads）
```

数据库格式见 `sw/proxy/core/pc_ruledb.h`：IP 段合并成有序区间（二分查找），域名集是开放寻址哈希表
（逐级查后缀），一次查询只读几个字。

### 从 Surge 配置生成

`scripts/surge_router.py` 把 Surge（macOS）正在用的配置转成路由器的配置和规则数据库：

```bash
surge-cli --raw policy-group list > groups.json         # 各分组的成员和当前选择
scripts/surge_router.py ~/Library/Application\ Support/Surge/Profiles/<配置>.conf groups.json out/ [keep.json]
#  -> out/config-surge.yaml（Flash 0xF00000）+ out/ruledb-surge.bin（Flash 0x800000，两者要一起换）
```

* **规则**：
  * 按 `[Rule]` 原顺序转换。连续的、出口相同的 RULE-SET 合成数据库里的一个规则集，它们的 DOMAIN-KEYWORD 放在前面。
  * 列表直接取自 Surge 的 External Resource 缓存，内容和 Surge 用的完全一样。
  * 路由器看不到发起连接的是哪个程序，所以 PROCESS-NAME 规则要换成该程序用到的域名。做法是把程序名和它的域名规则写进 `keep.json` 的 `process`，例如
    `{"ChatGPT.app": ["DOMAIN-SUFFIX,chatgpt.com", "DOMAIN-KEYWORD,openai"]}`。
    转换后的规则放在原规则的位置，出口也和原规则相同。这些规则对局域网里所有设备生效，而不只是那个程序。
  * `process` 里没列出的 PROCESS-NAME 规则，以及 URL-REGEX、IP-CIDR6 规则，都会被丢弃，并报告数量。
* **分组**：
  * select 组变成它的当前选择（逐层展开）；`keep.json` 里列出的组保留为路由器分组，可通过控制接口切换。
  * Surge 表达不了的出站（如 VLESS + REALITY）写在 `keep.json` 的 `extra_proxies` 里，加进指定的 select 分组。
  * url-test / fallback 组保留原类型，成员只留路由器有的节点。
  * 订阅里每个地区挑几个 1x 节点，组成地区 url-test 组。
  * 带 `underlying-proxy` 的代理变成代理链。
  * 代理支持 ss 和 trojan（`sni`、`skip-cert-verify`、`server-cert-fingerprint-sha256`；名字里的空格换成 `-`）。
* **核对**：`scripts/surge_compare.py` 从每个列表抽出域名、后缀和关键字，加上常用网站，先解析出地址，再分别用
  `surge-cli rule match` 和与固件同一份代码的 `sw/proxy/test/route_check.c` 判定，比较两边的出口。
  作者的配置 512 个名字中 509 个相同，剩下 3 个是两边 DNS 拿到的 CDN 地址不同。
  解析不了的名字不能拿来比：Surge 对它们按 `dns-failed` 走 FINAL。

## 性能（仿真实测，周期精确，换算到 100 MHz）

同一份基准固件（`sw/baremetal/bench`）跑在两种 CPU 上：

| | VexRiscv-SMP | VexiiRiscv |
|---|---|---|
| 主存顺序读 | 12 周期/字 | 4 周期/字 |
| memcpy | 14.7 周期/B（libc 逐字节） | 1.7–2.4 周期/B（字拷贝 + 写回缓存） |
| ChaCha20-Poly1305 软件 | 57.5 周期/B | 51 周期/B |
| ChaCha20-Poly1305 硬件 | 43.9 周期/B（缓冲引擎，CPU 搬数据） | **5.8 周期/B（DMA 引擎）** |
| **Shadowsocks 编解码（单方向）** | 11 Mbps（软件） / 15 Mbps（缓冲引擎） | **79 Mbps（DMA 引擎）** |

结论：瓶颈不在加密运算本身，而在 CPU 的内存子系统（VexRiscv 写直通 D$ + 无突发总线）。
换 VexiiRiscv（写回缓存）+ DMA 引擎后，代理编解码快了约 7 倍。

端到端（真实主机经 TAP 接入仿真 SoC：LAN curl → 固件 → shadowsocks-rust ssserver → HTTP，
`E2E_CPU=vexii scripts/sim-e2e.sh`），1 MB 传输，按固件周期计数换算到 100 MHz：

| 优化步骤 | SS 下载 | SS 上传 | 直连 |
|---|---|---|---|
| CPU 从 MAC SRAM 槽位拷贝帧 | 5.9 Mbit/s | 18.9 | 25.6 |
| + 以太网 DMA（零拷贝收、分散聚集发、硬件校验和） | 32.0 | 32.3 | 75.2 |
| + 非对齐 memcpy、SS 载荷对齐、整行 DMA 写 | 41.4 | 38.3 | 76.1 |
| + 加密引擎 AXI 突发 + 一次性 AEAD | 51.2 | 42.0 | 75.8 |
| **+ DMA 拷贝引擎** | **65.9** | **54.1** | **85.1** |

之后连接改为"会话不带缓冲区、在共享暂存区就地解码"（为了支持上千条连接）并加了新协议和 AES-GCM 引擎，
同样条件下（1 MB，换算到 100 MHz）：

| 出站 | 下载 | 上传 |
|---|---|---|
| Shadowsocks chacha20-ietf-poly1305（ChaCha 引擎） | 66.0 Mbit/s | 47.3 |
| Shadowsocks aes-256-gcm（AES-GCM 引擎） | 68.6 | 44.3 |
| VMess chacha20-poly1305 | 58.3 | — |
| VMess aes-128-gcm（AES-GCM 引擎） | 56.8 | — |
| 直连 | 79.1 | — |

（仿真里主机侧 TCP 按真实时间运行、SoC 慢约 1000 倍，单次结果有 ±10% 左右波动。）
`E2E_PROFILE=1` 会打开固件里的采样分析器（CLINT 定时中断采 PC），并把每次传输的热点映射到函数。

加密引擎改为任意对齐 + 直接分散读 pbuf 链（去掉代理路径上最后两次整块拷贝）、会话快照只存会变的
前几十字节、直连 TCP 走 NAT 并加上硬件快路径（"SG"一列），再把连接的泵送从"每收到一个 TCP 段就编解码
一次"改为"每轮主循环（两个 MAC 这一轮收到的帧都处理完之后）每条连接泵送一次"（"批量泵送"一列）之后
（1 MB，换算到 100 MHz）：

| 出站 | SG 下载 / 上传 | 批量泵送 下载 / 上传 |
|---|---|---|
| Shadowsocks chacha20-ietf-poly1305（ChaCha 引擎） | 78.3 / 47.1 Mbit/s | **110.2 / 101.9** |
| Shadowsocks aes-256-gcm（AES-GCM 引擎） | 83.8 / 47.1 | **107.1 / 102.4** |
| VMess chacha20-poly1305 | 62.5 / — | 91.3 / — |
| VMess aes-128-gcm（AES-GCM 引擎） | 62.9 / — | 82.8 / — |
| 直连（经代理终结，需嗅探 SNI/Host 的连接） | 95.8 / — | 131.1 / — |
| **直连 NAT（硬件快路径）** | **728 / 606** | **725 / 599** |

批量泵送对上传的作用最大：以前每个 1460 字节的段单独编码成一个 SS 块（1460 + 34 字节），发出去是一个满段
加一个 34 字节的小段，WAN 侧帧数（和对端的 ACK）翻倍；现在 CPU 忙的时候帧在收队列里攒着，一次泵送把一批段
编成一个块。1 MB 上传时 WAN 发出的帧从 1361 降到 768，对端 ACK 从 1033 降到 617。

SS 路径上 `memcpy` 原来占 CPU 采样的约 11%，现在不再出现；剩下的是等待加密引擎（14–24%）和 lwIP 协议
处理。直连 NAT 时 CPU 基本空闲，仿真里的速率受限于主机侧经 TAP 注入帧的速度（真板上限是千兆线速）。
注意分析器本身：每次传输结束时输出热点要扫一遍 16 KB 的计数，旧版扫 24 遍（几百万周期），恰好算进
紧接着开始的下一次传输，曾让直连的测量值低了约 20%，现在只扫一遍。VMess 的结果还包含建连时的头部
密钥派生（嵌套 HMAC-SHA256，软件实现），受宿主负载影响波动更大（±15%）。

之后又在共用收发路径（输入队列、等加密引擎时收帧）、引擎（密钥流双缓冲、读 FIFO 64 拍、Poly1305 并行进位）
和 DMA 总线（交织）上继续优化。完整回归的非剖析固件结果（1 MB，100 MHz）如下：

| 出站 | 下载 / 上传（Mbit/s） |
|---|---|
| Shadowsocks chacha20-ietf-poly1305 | **252.7 / 264.1** |
| Shadowsocks aes-256-gcm | 244.5 / 232.3 |
| VMess chacha20-poly1305 | 178.3 / — |
| VMess aes-128-gcm | 203.9 / — |
| VLESS + REALITY（下载 AES-128-GCM / 上传 ChaCha20，含握手） | 186 / 157（完整回归；上传单跑 212） |
| 直连（经代理终结） | 326.5 |
| 直连 NAT | 741 / 750 |

### 真板实测（107.5 MHz，JTAG 加载的测试比特流 + 同源固件）

| 路径 | 下载（Mbit/s） | 上传（Mbit/s） |
|---|---|---|
| 直连 NAT（硬件快路径） | 544 / 596 | 670 / 657 |
| Shadowsocks chacha20-ietf-poly1305 | 256 / 272 | 353 / 349 |
| Shadowsocks aes-256-gcm | 296 / 292 | 331 / 328 |

* 测法：50 MiB × 2 轮；服务端（shadowsocks-rust + HTTP，`scripts/board_bench.py`）在同一个家庭网络里，
  经 Wi-Fi 接入，所以 NAT 这一项也就是这条链路的上限。
* 机场节点（Cloudflare 25 MB）：TW 150、HK 124、JP 121、SG 86、US 69 Mbit/s。真实代理流量的瓶颈在线路上，
  本地 ss 下载时 CPU 约 40% 空闲。
* 剖析：TSO 让每字节 CPU 开销从约 3.9 降到 2.7 周期；WAN 1024 缓冲让 RX 复制（memcpy）从 20% 降到约 1%。
* 频率：带 ChaCha 引擎时 110 MHz 时序不收敛（见上）；107.5 MHz 的 SDRAM 用 CL=3、MMCM 开机动态相位校准；
  100 MHz 版 WNS 余量最大，作为保底。

### 真板实测（110 MHz，当前 Flash 版：RSA 引擎 + 硬件看门狗，无 ChaCha 引擎）

| 路径（Mac 有线接 LAN，下载 Ubuntu ISO，各 20 s） | 下载（Mbit/s） |
|---|---|
| Trojan（TLS 1.3，AES-256-GCM 引擎），单连接 | 217–230（4 次） |
| Trojan，3 路并行 | 合计 225 |
| 直连 NAT（硬件快路径，另一个镜像站） | 293–346 |

* Trojan 多开连接不再变快：受 CPU 限制。满速时约 44% 的 CPU 在加密路径上（其中 28% 是把收到的帧交给 AES-GCM 引擎，
  8% 是发送），其余是收包、lwIP 和 LAN 侧 GSO，合计约 4 周期 / 字节。
* RSA 引擎：2048 位公钥运算 467 µs（软件 23.9 ms）；Trojan 首次握手验整条证书链 7.0 ms，主循环最长一步 12.8 ms，
  之后的握手命中链缓存，最长一步 5.8 ms。X25519 引擎 2.5 ms。
* 复位：`POST /restart`、`/debug/trap`、`/debug/assert` 各 4 次，12 次全部 6–7 s 恢复；`/debug/hwhang`（关中断死循环）
  由硬件看门狗 26 s 恢复（20 s 超时 + 开机）。

## 目录

```
hw/i9plus_platform.py        引脚（修正了两颗 PHY 共用 MDIO/RESET、Flash 33 MHz 配置 + 压缩）
hw/i9plus_router.py          板级 SoC 顶层（--cpu vexriscv|vexii，含 MMCM 动态相位校准）
hw/sdrphy.py                 板级 SDR SDRAM PHY（IOB 打包 + 可调读采拍延迟 + M12L64322A-7 时序与上电序列）
hw/cpu_select.py             两种 CPU 的配置
hw/common.py                 内存布局、SDRAM（RMW）、以太网/加密/拷贝引擎接入、memguard
hw/axidma.py                 AXI 突发读/写主设备（各 DMA 引擎共用）
hw/ethdma.py                 以太网 MAC + DMA + 校验和卸载（test_ethdma.py）、网口交叉开关 PortSwap（test_portswap.py）
hw/dmacopy.py                DMA 拷贝引擎（test_dmacopy.py）
hw/natfast.py                NAT 快路径：硬件 TCP 流表 + 改写转发（test_natfast.py）
hw/crypto/                   ChaCha20-Poly1305 引擎（缓冲版 / DMA 版）、AES-GCM 引擎、X25519 引擎（x25519.py）、
                             SHA-256 引擎（sha256.py，可选）、RSA 模幂引擎（rsa.py）、
                             任意对齐 / 分散聚集 DMA 前端（realign.py）+ Python 参考实现 + 测试
sim/sim_router.py            Verilator 仿真 SoC（同 CPU/同内存映射；两个 MAC 背靠背或接 TAP）
sw/proxy/core/               proxy-core：加密、AEAD 后端、协议插件、配置/规则/嗅探
sw/proxy/linux/proxyd.c      Linux 版透明代理（epoll + nftables 重定向）
sw/proxy/test/               主机单元测试（run_unit.sh）、x86 端到端（proxyd / udp_check ↔ ssserver、sing-box）、仿真端到端
sw/baremetal/router/         裸机代理路由固件（lwIP + 驱动 + DHCP/DNS + TCP/UDP 代理 + TCP/ICMP NAT + SNTP
                             + 健康检查 probe.c + 温控 thermal.c + 网口角色 portdet.c + X25519 / SHA-256 / RSA 驱动）
sw/baremetal/bench/          基准固件
sw/baremetal/lwip-patches/   lwIP 补丁（透明拦截、索引、零拷贝、窗口、SACK 恢复、乱序队列、尾部丢包探测、
                             pcb 链表 O(1) 摘除、TCP 定时器分片）
sw/buildroot/                Linux 版：Buildroot 外部树（内核配置、OpenSBI 补丁、路由脚本）
sw/bootimg/, sw/dts/         Linux 版：linux.bin 加载器、设备树生成
docs/WHITEPAPER.md           设计白皮书
env/                         构建容器、测试容器、Vivado 包装（Debian 13 缺 libtinfo5）、依赖版本锁 deps.lock
scripts/                     同步、板端烧写 / 引导（board.sh）、JTAG 控制台记录（term.py）、仿真测试脚本、
                             规则数据库生成（mkruledb.py）、分析器报告（prof_report.py、prof_lines.py）、
                             真板基准（board_bench.py）、Surge 配置转换与核对（surge_router.py、surge_compare.py）、
                             换 place 策略重跑实现（vivado_explore.tcl）、布线后再优化（vivado_postroute.tcl）
```

## 构建与验证（构建机：Linux x86-64 + Docker，Vivado 2022.2）

除 Vivado 外都在容器 `fpga-linux-builder` 里跑。所有依赖（LiteX 各仓库、VexiiRiscv、lwIP 2.2.1、Buildroot）
按 `env/deps.lock` 里的 commit 检出（`make deps`）。在另一台机器上编辑时，`scripts/sync.sh` 把源码同步到
构建机（`BUILD_HOST=<ssh 主机名>`）。

```bash
BUILD_HOST=<构建机> scripts/sync.sh             # 本机 -> 构建机:~/FPGA-Linux（REMOTE_DIR 可改）
make image-docker deps                          # 一次性：容器镜像、LiteX、Buildroot
docker build -t fpga-linux-test env/test        # 一次性：端到端测试镜像（shadowsocks-rust + sing-box）

# 裸机代理路由
make bitstream HW_OUT=$PWD/build/hw-vexii HW_ARGS=--cpu=vexii           # SoC + Vivado
env/run.sh make -C sw/baremetal/router BUILD_DIR=$PWD/build/hw-vexii    # 固件 router.bin

# 生产版比特流（107.5 MHz）：余量只有几十 ps，LiteX 流程不收敛时从综合检查点换 place 策略重跑实现
make bitstream HW_OUT=$PWD/build/hw-1075 HW_ARGS="--cpu=vexii --console=serial --sys-clk-freq=107.5e6 \
    --vexii-extra=--relaxed-btb --wan-nbufs=1024 --vivado-place=AltSpreadLogic_medium"
vivado -mode batch -source scripts/vivado_explore.tcl \
    -tclargs build/hw-1075/gateware/i9plus_router_synth.dcp build/hw-1075/explore Explore   # 收敛才出 .bit/.bin
vivado -mode batch -source scripts/vivado_postroute.tcl \
    -tclargs build/hw-1075/explore/route.dcp build/hw-1075/postroute   # 差十几 ps 时：布线后再优化两轮

# 验证
env/run.sh bash sw/proxy/test/run_unit.sh                                     # proxy-core 单元测试（ASan/UBSan；含 Vision 白盒测试、RSA / X.509 对 OpenSSL）
docker run --rm --cap-add NET_ADMIN -v $PWD:/w:ro fpga-linux-test \
    bash /w/sw/proxy/test/e2e_linux.sh                                        # 全部协议 TCP+UDP 对真实服务端（含 Vision + 内层 HTTPS）
cd hw && ../env/run.sh python3 crypto/test_chacha20poly1305_dma.py && cd ..   # 引擎 RTL 仿真
cd hw && ../env/run.sh python3 crypto/test_aesgcm_dma.py && cd ..
cd hw && ../env/run.sh python3 crypto/test_sha256.py && cd ..
cd hw && ../env/run.sh python3 crypto/test_rsa.py && cd ..                    # RSA 引擎（--quick：只测 4 个单元）
make bench BENCH_CPU=vexii                                                    # 性能基准（仿真）
E2E_CPU=vexii scripts/sim-e2e.sh                                              # 端到端（仿真 + TAP，E2E_CONNS 并发数）
E2E_CPU=vexii E2E_ONLY=swap E2E_SWAP=1 scripts/sim-e2e.sh                     # 网线插反（PHY 0 接上游）；E2E_WAN_DHCP=1：WAN 走 DHCP
E2E_CPU=vexii E2E_ONLY=keys E2E_CFLAGS=-DKEY_LONG_MS=300 scripts/sim-e2e.sh   # 按键（仿真寄存器按下）
E2E_CPU=vexii E2E_ONLY=trojan scripts/sim-e2e.sh                              # 只测 Trojan（运行时 PUT /configs?save=false 加出站）
```

## 烧写（接板子的电脑上）

Flash 布局：`0x000000` 比特流，`0x400000` 固件（BIOS flashboot 格式：长度 + CRC32 + 镜像），
`0x800000` 规则数据库（7 MB，可选），`0xF00000` 配置（可选；`#i9cfg` 开头、NUL 结尾）。固件里另外编进一份
全部直连的配置（`CONFIG=config-direct.yaml`）：Flash 里的配置缺失或解析失败时退回到它。
脱机运行要用串口控制台版（`--console=serial`）：JTAG UART 没有终端读的时候，BIOS 的输出会卡住。

```bash
scripts/board.sh fetch      # 从构建机取 build/images/*
scripts/board.sh load       # 只加载比特流（掉电丢失）
scripts/board.sh flash      # 写 Flash
scripts/board.sh console    # 串口 115200
```

**只有 JTAG 线（FT2232H，没有 Ext-Board 的 CH347 串口）时**：比特流把控制台做到 JTAG 上
（BSCANE2 JTAG UART），同一根线既加载比特流、又当控制台、又把固件送进内存，不写 Flash。

```bash
# 构建机：生成工程后在宿主机上跑 Vivado，固件按这个 SoC 的 csr.h 编译
env/run.sh python3 hw/i9plus_router.py --output-dir=build/hw-vexii-jtag --cpu=vexii --console=jtag
(cd build/hw-vexii-jtag/gateware && ../../../env/vivado.sh bash build_i9plus_router.sh)
env/run.sh make -C sw/baremetal/router BUILD_DIR=$PWD/build/hw-vexii-jtag && cp sw/baremetal/router/router.bin build/hw-vexii-jtag/
# 接板子的电脑：litex_term + OpenOCD（scripts/openocd_ft2232.cfg）
BUILD=hw-vexii-jtag scripts/board.sh fetch
CABLE=ft2232 CONSOLE=jtag scripts/board.sh boot      # 比特流进 SRAM + 串行引导固件到内存
```

固件进入主循环后，控制台输出先进 32 KB 缓冲、由主循环按 UART FIFO 余量送出，打印不会阻塞转发；
开机阶段的输出仍同步等待 UART，所以 JTAG 控制台版本启动时要有终端在读。`scripts/term.py` 可以在
伪终端里运行 litex_term 并把输出记到文件（`--log`、`--secs`、`--until`）。

调试固件：上面的 `make` 加 `EXTRA_CFLAGS=-DI9_TUNE`，多一个 `PUT /debug/tune?wnd=<KB>&budget=<KB>&cc=<0 NewReno|1 CUBIC|2 BBR>`
（`wnd=0`：按 RTT，默认），运行中切换接收窗口上限和拥塞控制，对之后的新连接生效，用来在同一条线路上交替对比。

> LiteEth 的 7 系列 RGMII PHY 只支持 1000 Mbps：两个网口的对端必须是千兆口。

## 已知限制 / 下一步

* 实板进度：从 Flash 启动、日常使用。SDRAM 用 I9SDRPHY `rdly=1` + IOB 打包 + MMCM 开机动态相位校准
  （100 MHz 窗口 50/84 步 ≈ 5.95 ns）。代理（SS / SS 2022 / simple-obfs）已对真实服务器验证，包括代理链、
  健康检查、温控和 X25519 自检；VMess 只在仿真里对 sing-box 测过。
* 协议：
  * VLESS 只支持 REALITY（`flow` 为空或 `xtls-rprx-vision`），只在仿真和 Linux 端到端里对 sing-box 测过，没接过真实服务端。
  * Trojan 只认 RSA 证书（Let's Encrypt 的 RSA 链可以，ECDSA 证书不行），不转发 UDP；vmess+tls 没做。
  * ws/grpc 传输、SS 插件（simple-obfs http 以外）、SS 2022 多用户都没有。
  * QUIC 系（Hysteria2/TUIC）在这块板子上不现实。
* SOCKS5 / HTTP 出站不转发 UDP；UDP 规则按 IP 或 DNS 记录的域名匹配（不嗅探 QUIC 的 SNI）。
* 不做 IPv6；traceroute 之类依赖 ICMP 差错报文的工具看不到中间跳（TCP/UDP 在路由器终结）。
* 代理吞吐（真板 SS 约 250–300 Mbit/s）受限于单颗 CPU 跑 lwIP，以及唯一一颗 32 位 SDR SDRAM 的带宽
  （代理每 1 MB 净荷要搬 4 MB 以上）。能按域名 / 规则在 SYN 上判定的直连走 NAT 硬件快路径，不受此限。
* 主频卡在 VexiiRiscv 的 late-ALU 分支 → 取指路径上，要再提频得改 CPU 流水线（分支晚一拍跳转）。
  BRAM 已 74/75，放不下更大的 I$（32 KB 时代理和直连都能快 6–9%）。
* 代理链只支持一层、只支持 TCP；链式出口不转发 UDP（QUIC 会退回 TCP）。
* 仿真器宿主侧（LiteX 的 C 仿真模块）在开启 ASLR 时偶发 SIGBUS，测试脚本用 `setarch -R` 规避。

## 许可

本项目自己的代码以 MIT 许可发布（见 `LICENSE`）。第三方部分见 `THIRD_PARTY.md`：
`sw/baremetal/lwip-patches/` 是对 lwIP（BSD-3-Clause）的补丁，`sim/spinor_model.py` 来自 LiteX（BSD-2-Clause），
LiteX / VexiiRiscv / lwIP / Buildroot 本身由 `make deps` 按 `env/deps.lock` 拉取，不在本仓库中。
