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
| 状态 | 真板验证（110 MHz，两个千兆口接网线实测）+ 仿真端到端（真实 ssserver / sing-box） | 需要外接内存（扩展口接 SDRAM/HyperRAM）才能用 |

> 裸机版已在真板上运行（比特流加载到 FPGA SRAM、固件经 JTAG 引导）：110 MHz，SDRAM 全量 memtest 通过，
> LAN 接电脑、WAN 接家用路由器，DHCP / DNS / NAT / 硬件快路径工作正常，下载速度与同一路由器下的 Wi-Fi
> 持平（230–330 Mbit/s，受外网带宽限制）。代理协议的吞吐数据来自 Verilator 周期精确仿真。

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
* **加密引擎**有两个版本：`hw/crypto/chacha20poly1305.py`（带 8 KB 缓冲区，CPU 搬数据；给没有 DMA 口的
  VexRiscv）和 `hw/crypto/chacha20poly1305_dma.py`（DMA：AXI 突发读预取、写 FIFO、密钥流双缓冲、
  末尾字节掩码；"一次性"模式一条命令完成 INIT + 加/解密 + 求标签）。两者都对照 RFC 8439 测试向量和
  随机长度/分段/随机总线延迟逐字节验证。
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
* 时序：各 DMA 主设备的 AR/AW 都由寄存器驱动（命令先锁存再上总线，没有穿过 AXI 仲裁器的组合路径）；
  Poly1305 的系数先打一拍再进 DSP 乘法，5 路乘积求和分两级流水（每 16 字节块 15 周期）；AES-GCM 的
  密钥流启动信号也先打一拍再去驱动 S 盒 BRAM 地址。
* 每个加速器都有 Migen 单元测试（随机总线延迟的 AXI 存储模型 + 突发规则检查 + 逐字节比对）：
  `hw/test_ethdma.py`、`hw/test_dmacopy.py`、`hw/test_natfast.py`（各类帧 × 随机间隔/背压/流表改写，
  逐字节对照 Python 参考的改写结果和计数）、`hw/crypto/test_chacha20poly1305_dma.py`、
  `hw/crypto/test_aesgcm_dma.py`（随机源/目的/AAD 字节偏移、原地操作、随机切成 1–16 段的分散源，
  检查目的地址前后字节不被改写）。

Vivado 2022.2 实现结果（xc7a50tfgg484-1，100 MHz，时序满足）：

| 配置 | LUT | FF | BRAM | DSP | WNS |
|---|---|---|---|---|---|
| VexRiscv-SMP + 缓冲引擎（Linux 版） | 12061 (37%) | 10067 | 60/75 | 24 | +0.19 ns |
| VexiiRiscv + 以太网 DMA + 加密 DMA + 拷贝引擎 | 17302 (53%) | 17557 | 56.5/75 | 24 | +0.24 ns |
| 上一行 + AES-GCM 引擎 | 20849 (64%) | 19679 | 61.5/75 | 24 | +0.004 ns |
| **上一行 + SPI Flash 主控（固件擦写 Flash；裸机版，当前）** | 21877 (67%) | 19882 | 61.5/75 | 24 | +0.085 ns |

AES 引擎的 S 盒地址来自寄存器，Vivado 把其中一部分放进了 BRAM（+5 块）。最差路径在 VexiiRiscv 的
分支预测器里（与 AES 无关），逻辑变多后布局更挤，余量变小但仍满足。

## 固件：裸机代理路由（`sw/baremetal/router`）

* **lwIP 2.2.1**（NO_SYS），三个小补丁（`sw/baremetal/lwip-patches/`）：LAN 口进来的**任意目的地址**
  TCP 都可以在本机终结，原始目的地址就是新 pcb 的本地地址（走代理、或要嗅探 SNI/Host 的连接）；其他主机的 UDP 交给一个
  "兜底" UDP pcb（UDP/53 仍由 DNS 中继处理）；连接按四元组建哈希索引（含 TIME-WAIT），收包查找
  不再遍历链表，上千条连接时新连接的建立开销不随连接数增长。
* **proxy-core**（`sw/proxy/core`，与 Linux 版共用的可移植 C 库）：
  * 可插拔协议接口 `pc_proto.h`：协议只是编解码器，不做 I/O、**不持有数据缓冲区**（会话几百字节）；
    下行按"步"在调用方的缓冲区里就地解码，会话可快照/恢复（发送队列满时撤销一次编解码）。
  * 协议插件，均与真实服务端（shadowsocks-rust 1.25、sing-box 1.12）实测互通：

    | `type` | 加密 / 说明 | TCP | UDP |
    |---|---|---|---|
    | `ss` | chacha20-ietf-poly1305、aes-128-gcm、aes-256-gcm | ✓ | ✓（UDP 中继） |
    | `ss` | 2022-blake3-aes-128-gcm / aes-256-gcm / chacha20-poly1305（单用户） | ✓ | ✓ |
    | `vmess` | AEAD 头（alterId 0）；cipher auto / aes-128-gcm / chacha20-poly1305 / none / zero | ✓ | ✓（走 TCP 流） |
    | `socks5` | 可选用户名密码 | ✓ | — |
    | `http` | CONNECT，可选 Basic 认证 | ✓ | — |

    VMess 和 SS 2022 带时间戳：固件用 SNTP 对时（`ntp-server`，默认 pool.ntp.org），对时前不建这两种会话。
    TLS 类（Trojan、VLESS、vmess+tls/ws）还没有：需要 TLS 1.3 客户端。
  * 密码学：ChaCha20-Poly1305、AES-GCM（软件 / FPGA 引擎，自动选择）、SHA-1/256、HMAC/HKDF、BLAKE3、
    SHAKE128、XChaCha20（HChaCha20）、MD5、CRC32、FNV-1a，全部对照公开向量或 Python 参考实现测试。
  * mihomo 风格 YAML 子集配置、规则（DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / MATCH →
    代理名 / DIRECT / REJECT）、**TLS SNI / HTTP Host 嗅探**（按域名发给代理服务器，避开本地 DNS 污染）。
* LAN：192.168.10.1/24，DHCP 服务（.100–.199），DNS 中继（发往任意地址的 53 端口也会被劫持并以原地址应答）。
* WAN：DHCP 客户端，或配置里写静态地址。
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
   Flash（4 KiB 扇区擦除 + 页编程 + 回读校验），重启后仍然有效：

   ```bash
   H="Authorization: Bearer <secret>"
   curl -H "$H" http://192.168.10.1:9090/configs/raw > my.yaml          # 当前配置
   curl -H "$H" -X PUT --data-binary @my.yaml http://192.168.10.1:9090/configs   # 替换（规则、代理、组）
   curl -H "$H" -X PUT -d '{"name":"vps-vmess"}' http://192.168.10.1:9090/proxies/PROXY   # 切换组成员
   curl -H "$H" http://192.168.10.1:9090/connections                     # 当前连接
   curl -H "$H" -X DELETE http://192.168.10.1:9090/connections           # 断开全部（让新规则作用于所有连接）
   ```

### 规则与规则数据库

规则按 mihomo 语义"第一条命中"，但不再逐条比较：精确域名、域名后缀、IP-CIDR 前缀分别建哈希索引，
匹配代价与规则条数无关（主机上 5 万条规则加载 37 ms、每次匹配 0.4 µs）。支持 `DOMAIN`、
`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`SRC-IP-CIDR`、`DST-PORT`、`NETWORK`、`GEOIP`、
`GEOSITE`、`RULE-SET`、`MATCH`，以及 `select` 型 `proxy-groups`（url-test/fallback 先按 select 处理）；
不认识的规则（AND/OR、PROCESS-NAME…）跳过并计数。

内联规则放在内存里；大规则集（国家 IP 段、GEOSITE、rule-providers 的列表）放在 **SPI Flash** 里原地查找，
不占内存、不占 FPGA 逻辑：板上 16 MB Flash 只用了约 2.3 MB，0x800000 起 7 MB 给规则数据库。

```bash
scripts/mkruledb.py -o ruledb.bin --geoip cn=cn_cidr.txt --geosite cn=china_domains.txt --set ads=reject.txt
scripts/board.sh ruledb ruledb.bin           # 写到 Flash 0x800000
# 配置里：GEOIP,CN,DIRECT / GEOSITE,cn,DIRECT / RULE-SET,ads,REJECT（rule-providers 里声明 ads）
```

数据库格式见 `sw/proxy/core/pc_ruledb.h`：IP 段合并成有序区间（二分查找），域名集是开放寻址哈希表
（逐级查后缀），一次查询只读几个字。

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

110 MHz：真板验证通过（`--sys-clk-freq=110e6 --vexii-extra=--relaxed-btb`，Vivado place 策略
`ExtraNetDelay_high`，WNS +0.007 ns），SDRAM 自动用 CL=3，BIOS 相位扫描窗口 42/63 步（240°），
memtest 全过，内存写 82 / 读 90 MiB/s。上表按周期计数，110 MHz 下 CPU 受限的部分再快 10%。

## 目录

```
hw/i9plus_platform.py        引脚（修正了两颗 PHY 共用 MDIO/RESET、Flash 33 MHz 配置 + 压缩）
hw/i9plus_router.py          板级 SoC 顶层（--cpu vexriscv|vexii，含 MMCM 动态相位校准）
hw/sdrphy.py                 板级 SDR SDRAM PHY（IOB 打包 + 可调读采拍延迟 + M12L64322A-7 时序与上电序列）
hw/cpu_select.py             两种 CPU 的配置
hw/common.py                 内存布局、SDRAM（RMW）、以太网/加密/拷贝引擎接入、memguard
hw/axidma.py                 AXI 突发读/写主设备（各 DMA 引擎共用）
hw/ethdma.py                 以太网 MAC + DMA + 校验和卸载（test_ethdma.py）
hw/dmacopy.py                DMA 拷贝引擎（test_dmacopy.py）
hw/natfast.py                NAT 快路径：硬件 TCP 流表 + 改写转发（test_natfast.py）
hw/crypto/                   ChaCha20-Poly1305 引擎（缓冲版 / DMA 版）、AES-GCM 引擎、任意对齐 / 分散聚集
                             DMA 前端（realign.py）+ Python 参考实现 + 测试
sim/sim_router.py            Verilator 仿真 SoC（同 CPU/同内存映射；两个 MAC 背靠背或接 TAP）
sw/proxy/core/               proxy-core：加密、AEAD 后端、协议插件、配置/规则/嗅探
sw/proxy/linux/proxyd.c      Linux 版透明代理（epoll + nftables 重定向）
sw/proxy/test/               主机单元测试（run_unit.sh）、x86 端到端（proxyd / udp_check ↔ ssserver、sing-box）、仿真端到端
sw/baremetal/router/         裸机代理路由固件（lwIP + 驱动 + DHCP/DNS + TCP/UDP 代理 + TCP/ICMP NAT + SNTP）
sw/baremetal/bench/          基准固件
sw/baremetal/lwip-patches/   lwIP 透明拦截补丁
sw/buildroot/                Linux 版：Buildroot 外部树（内核配置、OpenSBI 补丁、路由脚本）
sw/bootimg/, sw/dts/         Linux 版：linux.bin 加载器、设备树生成
docs/WHITEPAPER.md           设计白皮书
env/                         构建容器、测试容器、Vivado 包装（Debian 13 缺 libtinfo5）、依赖版本锁 deps.lock
scripts/                     同步、板端烧写 / 引导（board.sh）、JTAG 控制台记录（term.py）、仿真测试脚本、
                             规则数据库生成（mkruledb.py）、分析器报告（prof_report.py）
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

# 验证
env/run.sh bash sw/proxy/test/run_unit.sh                                     # proxy-core 单元测试（ASan/UBSan）
docker run --rm --cap-add NET_ADMIN -v $PWD:/w:ro fpga-linux-test \
    bash /w/sw/proxy/test/e2e_linux.sh                                        # 全部协议 TCP+UDP 对真实服务端
cd hw && ../env/run.sh python3 crypto/test_chacha20poly1305_dma.py && cd ..   # 引擎 RTL 仿真
cd hw && ../env/run.sh python3 crypto/test_aesgcm_dma.py && cd ..
make bench BENCH_CPU=vexii                                                    # 性能基准（仿真）
E2E_CPU=vexii scripts/sim-e2e.sh                                              # 端到端（仿真 + TAP，E2E_CONNS 并发数）
```

## 烧写（接板子的电脑上）

Flash 布局：`0x000000` 比特流，`0x400000` 固件（BIOS flashboot 格式：长度 + CRC32 + 镜像），
`0xF00000` 配置（可选）。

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

> LiteEth 的 7 系列 RGMII PHY 只支持 1000 Mbps：两个网口的对端必须是千兆口。

## 已知限制 / 下一步

* 实板进度：SDRAM（I9SDRPHY `rdly=1` + IOB 打包 + MMCM 开机动态相位校准；100 MHz 窗口 50/84 步 ≈ 5.95 ns，
  110 MHz 窗口 42/63 步）与裸机路由固件已在真板通过全量 Memtest；两个 RGMII 千兆口接网线实测通过
  （DHCP、DNS、直连 NAT + 硬件快路径）。代理协议（SS / VMess）还没有在真板上对真实服务器测吞吐。
  Flash 里还是旧版本（真板测试都是加载到 SRAM）。
* 协议：Trojan / VLESS / vmess+tls 需要 TLS 1.3 客户端（X25519 + HKDF + 现有 AEAD 引擎，可按
  `pc_proto.h` 接入）；ws/grpc 传输、SS 插件、SS 2022 多用户没有。REALITY / XTLS-Vision、
  QUIC 系（Hysteria2/TUIC）在这块板子上不现实。
* SOCKS5 / HTTP 出站不转发 UDP；UDP 规则按 IP 或 DNS 记录的域名匹配（不嗅探 QUIC 的 SNI）。
* 不做 IPv6；traceroute 之类依赖 ICMP 差错报文的工具看不到中间跳（TCP/UDP 在路由器终结）。
* 代理吞吐（100 MHz 下 SS 约 100–110 Mbit/s、VMess 约 80–90 Mbit/s，110 MHz 再快约 10%）受限于单颗
  CPU 跑 lwIP，而不是 FPGA 资源；能按域名/规则在 SYN 上判定的直连走 NAT 硬件快路径，不受此限。主频已到
  110 MHz（VexiiRiscv 自身约 112 MHz 封顶）。下一步：不再忙等加密引擎（与 CPU 并行），再往后是第二颗
  CPU 核或硬件 TSO/LRO。
* 仿真器宿主侧（LiteX 的 C 仿真模块）在开启 ASLR 时偶发 SIGBUS，测试脚本用 `setarch -R` 规避。

## 许可

本项目自己的代码以 MIT 许可发布（见 `LICENSE`）。第三方部分见 `THIRD_PARTY.md`：
`sw/baremetal/lwip-patches/` 是对 lwIP（BSD-3-Clause）的补丁，`sim/spinor_model.py` 来自 LiteX（BSD-2-Clause），
LiteX / VexiiRiscv / lwIP / Buildroot 本身由 `make deps` 按 `env/deps.lock` 拉取，不在本仓库中。
