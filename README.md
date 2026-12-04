# TP-Link TL-RAC1950G（易展版）固件逆向笔记

> **声明**：本文为作者对自己**自有设备**的合法安全研究笔记，仅用于学习交流与厂商安全改进。文中不含任何可远程利用的有效攻击路径（事实上所有网络侧执行通道均已证实不可用），亦不含任何账户凭据。请勿将此类技术用于未授权设备。

- 研究对象：TP-Link **TL-RAC1950G 易展版**（AX1950，SoC: **MediaTek MT7626**，OS: **VxWorks**，无 Linux 用户态）
- 研究目标：纯软件途径获取 shell / telnet
- 研究时间：2026-12
- 最终结论：**该固件没有编译任何 shell（无 telnetd/sshd/dropbear/busybox/`/bin/sh`），网络面上不存在任何存活的指令执行通道**。纯软件拿 shell 判死；唯一可行路径是 UART 进 U-Boot 控制台。

---

## TL;DR 成果一览

| 面 | 结果 |
|---|---|
| config.bin 配置加密 | ✅ 全破（静态 DES-ECB 密钥） |
| Web `/ds` API | ✅ 格式破译（含一个重要陷阱） |
| TDP 发现协议（UDP 20002） | ✅ 帧格式+校验和全破并实弹验证 |
| TMP 管理协议（TCP 20002/TLS） | ✅ 握手全通；⚠️ 业务层是固件自身的坏死代码 |
| 工厂 MacTool 通道 | 💀 全部断链（死代码） |
| U-Boot | ✅ 控制台存在，`tpl` 暗号中断，写 flash 不验签 —— **需 UART** |
| shell | ❌ 固件里根本没有 |

---

## 1. config.bin 配置文件加密（全破）

从管理界面导出的配置文件结构：

```
[0x000 .. 0xF4B)   明文头（含 "FIG" 魔数与机型元数据）
[0xF4B .. EOF)     DES-ECB 加密载荷（无 IV，ECB 模式）
```

**静态密钥**（硬编码于固件，全型号同值，可从固件镜像中直接提取）：

```
478da50bf9e3d2cf
```

解密（OpenSSL 3.x 需要启用 legacy provider）：

```bash
dd if=config.bin of=payload.bin bs=1 skip=$((0xF4B))
openssl enc -d -des-ecb -K 478da50bf9e3d2cf -in payload.bin -out dec.bin \
    -provider legacy -provider default
```

明文结构：

```
[0x00 .. 0x10)  16 字节 MD5（校验前缀）
[0x10 .. 0x54)  机型名等元数据
[0x54 .. EOF)   各配置模块记录（约 31 个模块的 JSON）
```

**导出端校验配方（已破解）**：头部 16 字节 MD5 = `md5(明文[0x54:EOF])`。

**导入端校验（未破解）**：上传配置时校验是另一套独立实现，直接改字节回传报错码 **-50914**。试过 HMAC/加盐/SHA/密文层 MD5 全部不通。破了它就能向设备注入任意配置——本文发布时仍未破，欢迎社区接力。

> ⚠️ 安全提示：由于 DES 密钥是全型号静态的，任何拿到你 `config.bin` 的人都能解出管理密码。**不要把配置备份发给别人**，厂商应改用每机随机密钥或非对称加密。

## 2. Web `/ds` API 格式

前端 JS（`lib_jquery.js`）封装的隐藏 JSON-RPC，比网页表单灵活得多：

```jsonc
// 读：模块 {"name": "section"}
{"network": {"name": "lan"}, "method": "get"}

// 写：模块 {section: {参数: 值}}
{"mesh": {"config": {"pbc_enable": "1"}}, "method": "set"}
```

**大坑**：用 `method: "do"` 写参数会返回 `error_code: 0` 但**静默不生效**（空操作）。必须用 `method: "set"`。我们因此在 DDNS 触发实验上浪费了三轮。

有趣的发现：`mesh.config.pbc_enable` 可以通过 API 直接开关 OneMesh 一键配对（PBC）窗口，无需按机身按键。

## 3. TDP 发现协议（UDP 20002）—— 全破并实弹验证

OneMesh/EasyMesh 的设备发现通道（`tdpd`）。16 字节帧头：

| 偏移 | 字段 | 要求 |
|---|---|---|
| 0 | version = 1 | 必须为 1，否则丢弃 |
| 1 | reserved = 0 | 必须为 0，否则丢弃 |
| 2 | type (u16 BE) | 本机仅处理 **2**（发现/通告） |
| 4 | length (u16 BE) | 载荷长度；总长 ≤ 0x400 |
| 6 | flags | **bit0 必须 = 1** 才处理；响应固定 `0x22` |
| 7 | reserved | |
| 8 | serial (u32) | 原样回显 |
| 12 | checksum (u32 BE) | 见下 |

**校验和算法**（从固件 0x3b8b84 附近逆向 + 实弹双重确认）：

> 把包头 `[12:16]` 替换成魔数 **`5a 6b 7c 8d`**，对整个包按 4 字节**大端字累加求和**（尾部不足 4 字节忽略），和值大端写回 `[12:16]`。
> 不是 CRC 表——比公开资料（Pwn2Own 2019 Archer A7 研究）猜测的简单得多。

手工构造 16 字节空包发往 `192.168.0.1:20002`，设备立即回复 TLV 通告：

```
TLV 1 (4B)  = 设备 LAN IP
TLV 2 (6B)  = MAC 地址
TLV 3 (nB)  = 默认 SSID
TLV 4 (4B)  = 硬件版本串
TLV 5 (nB)  = 完整型号名（UTF-8）
0xFF        = 结束符
```

serial 回显、flags=0x22、校验和算法全部命中预测。**但仅此而已**：21 种 type 只有 type 2 有响应；flags bit0=0 静默；任何内层 TLV/opcode 载荷都被忽略——**UDP 通道是纯发现通道，不接受指令**。真正的 OneMesh 配对走 802.11 管理帧（WPS PBC），不走 UDP。

## 4. TMP 管理协议（TCP 20002 / TLS）—— 握手全通，业务层坏死

TCP 20002 不是明文协议，是 **TLS 服务**：

- 证书：自签 **512 位 RSA**，`CN=SDMP, O=tplink, OU=SOHO`（SDMP 正是 config.bin 头部魔数——同一协议家族）
- Python `ssl` 模块握不过 512R（安全策略限制），用 `openssl s_client` 子进程做传输层可通：

```bash
openssl s_client -connect 192.168.0.1:20002 -tls1_2 \
    -legacy_renegotiation -quiet -verify_quiet -ign_eof
```

**握手流程（实弹全通）**：

1. 客户端发 4B assoc request：`00 00 01 00` → 服务器回 `01 00 02 00`（accept）
2. 客户端回发 `01 00 02 00`（assoc resp）→ 进入数据状态
3. 之后走 16B TDP 同格式内层包（见 `tools/tmp_client.py`），opcode：4=HELLO、5=DATA、6=BYE
4. HELLO 实测通过，服务器回包的校验和我们用同算法计算**分毫不差**（魔数累加法 ✓）

DATA 包格式可参考 **TALOS-2025-2284 / CVE-2025-62405**（AX53 上同一套 `tmpdServer.c`，字符串逐字吻合）：16B 头（`datalen+0x10 == 总长`、flags 必须 0）+ psession 载荷 `[svc(1B)][ver(1B)][opcode(2B BE)][token(4B)][json]`。

**但是——本机的 DATA 业务层是坏死代码**，这是本次研究最有意思的发现：

- 固件里 pservice 注册表只注册了 svc=0x02、0x04 两个 handler
- 两个 handler 的函数指针在镜像里**指向的是函数的中部/尾部**（一个是 `ldm sp,{...,pc}` 函数结尾）——典型的链接期地址错位。调用即跳进垃圾代码 → 任务崩溃 → 连接被杀
- 这完美解释了实测现象：HELLO 正常回包、**任何 DATA 包必被断开**、daemon 本身始终存活（每个 TLS 连接独立任务）
- 旁证：工厂 MacTool 的 dataType 调度器**零调用者**；9 个 MacTool 处理器（Write MAC/PIN/SN/CTEI、Key verify、FlashSign…）挂在一张文本命令表上，而表中"命令名"全是日志串断尾（如 `rite DevID failed.`）——坏指针，永远匹配不上

结论：**这批代码是从未在生产中启用的死代码**（工厂写 MAC/SN 走别的产线路径）。tmpd 网络可写面 = 仅 UDP 发现通告。

## 5. 固件"无 shell"实锤

对完整 VxWorks 主镜像的字符串/符号全面搜索：

- 无 `telnetd` / `sshd` / `dropbear` / `busybox` / `/bin/sh`
- Web 升级固件带 RSA 验签（公钥 `/conf/flash_sign_pk.pem`），改包签名过不去
- 唯一的完整交互控制台在 **U-Boot**

## 6. U-Boot 控制台（软件侧的全部希望，物理侧的最后门槛）

- 版本 2014.04，`bootdelay=1`，控制台提示符 `MT7626>`
- 中断暗号是字符串 **`tpl`**（不是"按任意键"，也不是 reset 键——reset 键是 GPIO，与串口无关）
- 进入后 `tftpboot` / `snor write` 等 flash 写操作**不验签** → 理论上可刷入自制固件
- 但这一切的前提是**串口（UART）**——MT7626 板上有 UART 焊点，¥10 的 CH340 即可。纯软件无法到达 U-Boot

## 7. 工具说明（`tools/`）

| 文件 | 用途 |
|---|---|
| `tdp_probe.py` | TDP UDP 帧构造器 + type2 发现探测（实弹验证用） |
| `tmp_client.py` | TMP/TLS 客户端：assoc → HELLO → DATA（经 `openssl s_client` 子进程） |
| `disas_annotate.py` | rizin 反汇编 + 字面量池字符串自动注释（VxWorks ARM32 镜像分析辅助） |

## 8. 参考

- [TALOS-2025-2284 / CVE-2025-62405](https://talosintelligence.com/vulnerability_reports/TALOS-2025-2284) — TP-Link AX53 tmpdServer 漏洞（与本机同族代码，DATA 包格式权威来源）
- Pwn2Own 2019 — TP-Link Archer A7 OneMesh/TDP 相关公开研究
- [ropbear/tmpcli](https://github.com/ropbear/tmpcli) — 开源 TMP 客户端实现

## 结语

一次非常完整的"把固件翻了个底朝天"的旅程：协议一层层剥开、握手一个个打通，最后发现门后面根本没有房间——**厂商根本没把 shell 编译进去，仅存的执行通道还是自家链接错的死代码**。留给社区的开放问题：config.bin **导入校验 -50914**（破了即可注入任意配置）。有进展欢迎 PR/issue。

*2026-12 · 研究者匿名*
