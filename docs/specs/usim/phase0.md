# USIM 阶段 0：无 `uicc.*` 路线的可行性证据

本文记录 **2026-11-30** 的阶段 0 实现与实测。目标不是宣告一个完整 USIM，而是验证后续文件系统、PIN、AKA 和手机互操作所依赖的 Java Card 平台机制。

## 1. 当前骨架与边界

- 卡侧 package：`card42.usim`（package AID `43 41 52 44 42 03`）；class AID `43 41 52 44 42 03 01`。
- 独立部署计划：`deploy/deploy-usim.conf`，实例 AID `A0 00 00 00 87 10 02 FF FF FF FF 89 FF FF FF`，安装权限 `CardReset`。
- 只依赖 `card42.common` 与标准 Java Card API；CAP import 不包含任何 `uicc.*` package。
- 单实例承载 MF、ADF USIM 和固定测试 `EF.ICCID`。复位后默认处于 MF；AID 选择进入 ADF。
- 固定 ICCID 原始值 `98 88 77 66 55 44 33 22 11 00`（仅测试，不是真实发行标识）。
- `CardReset` 由安装 target 传入；`scripts/gp.sh` 使用通用 `CARD_RESET_AID/CARD_RESET_PRIVS`，旧 `EMRTD_AID/EMRTD_PRIVS` 保持兼容。

当前**不是**生产 USIM：没有可写文件树、EF.DIR、PIN 验证、订阅密钥个性化或标准 AUTHENTICATE。以下两个 proprietary 命令只用于阶段 0：

| 命令 | 用途 |
|------|------|
| `80 F0 00 00 Lc=56 <K‖OP‖RAND‖SQN‖AMF> Le=00` | 返回 84 B 的 `OPC‖MAC-A‖MAC-S‖RES‖AK‖CK‖IK‖AK(f5*)`，供 TS 35.208 向量逐字节比对；生产接口不得返回 OPC |
| `80 F1 00 00 [Le]` | 返回协议、Java Card 持久/瞬态内存原值和最大提交容量；Le=`09`/`00`/无 Le 均可，只有非零且小于 9 的 Le 回 `6C09`，用于验证主机重试路径 |

两个探针在阶段 1+2 已改为 **ADM 验证后才允许执行**（`VERIFY ADM`），普通终端无法使用。

这些 probe 在声明生产 profile 前必须删除或变为明确的测试构建功能。

## 2. 已通过的验证

| 项目 | 命令/证据 | 结果 |
|------|-----------|------|
| J3R180 CAP 构建 | `make CARD_TARGET=j3r180 card-usim` | release/debug 均 converter **0 错 0 警** |
| USIM export 验证 | `make CARD_TARGET=j3r180 verify`；jcsl 同样执行 | 所有 export 0 错 0 警 |
| CAP 大小 | `build/deliverables/` | J3R180 release 17470 B、debug 22413 B；jcsl release 17471 B、debug 22416 B |
| 无禁止依赖 | `card/usim` import 与 CAP `Import.cap` | 无 `uicc.*`；仅 Java Card 标准包和 `card42.common` |
| 模拟器安装 | `make test-usim-sim` | common + USIM CAP LOAD，标准 USIM 实例 CREATE 成功 |
| 复位默认 MF | 连接后不选 ISD/AID，直接 `SELECT 3F00` | `9000` + MF FCP `62` |
| MF/ICCID | `SELECT 3F00/2FE2`、`READ BINARY`、偏移读、越界读 | 文件/FCP/内容正确；越界 `6B00` |
| USIM AID | 完整 15 B AID 和右截断 7 B AID | 均 `9000`，ADF FCP 含 `84` 实例 AID、安全属性与 PIN Status |
| 短 Le / GET RESPONSE | USIM SELECT 首次 Le=4 | applet 保留尾部；Oracle socket provider 自动完成检索，之后 pending 为空；显式 PC/SC 两段式路径留待真卡复核 |
| Milenage | TS 35.208 §4.3 全部 **20 组** f1/f1*/f2/f3/f4/f5/f5* | **20/20 逐字节一致**；jcsl 平均 APDU+计算约 0.287 ms（不是 J3R180  timing） |
| 项目回归 | `make test-unit`、`make test-both-sim` | 单测 **3298/3298**；既有 EMV+eMRTD 模拟器矩阵通过 |
| release 复测 | `CAP_MODE=release make test-usim-sim` | 与 debug 相同的阶段 0 套件全绿；20/20 Milenage |

重复构建日志在 `build/phase0/`（生成物，不入版本库）。

## 3. 真卡只读基线与逻辑通道结论

- 当前 J3R180 ATR：`3B 85 80 01 80 73 C8 21 10 0E`，同时宣告 T=0/T=1。
- ATR 历史字节 `10`：由卡分配通道号，**最大逻辑通道数为 1**。
- 原始 `00 70 00 01 00`（MANAGE CHANNEL 开新通道）实测回 **`6985`**；与 ATR 一致，属于平台只提供 basic channel 的限制，不是 USIM applet 缺陷。
- 因此首版互操作目标必须是 **basic-channel-only USIM**。需要额外逻辑通道的终端/手机不是当前路线的兼容对象，必须在阶段 3/5 的机型矩阵中单独记录。
- 真卡上原有 eMRTD LDS1 仍占 `CardReset`。当前 `card-usim-install` **不会**自动清除它，也不会隐式执行 DELETE；真卡阶段 0 必须单独确认部署与默认选中处理。

## 4. 阶段 1/2 的最小命令与 EF 清单（0.9 输出）

以下是从 ETSI TS 102 221 §8/§11 和 3GPP TS 31.102 §4/§7 推导的**自有测试网首版最小集**，不是对任意手机兼容性的保证。阶段 3 必须用目标 modem 实测补齐差异。

### 4.1 命令

1. `SELECT`：复位隐式 MF；P1=`00` FID、P1=`04` AID（含右截断）、P1=`08` 从 MF 的 path；P2 的 FCP/no-data 形式。阶段 1 再补 current-DF path、parent/child 与 SFI 规则，不能只保留阶段 0 的兼容捷径。
2. `READ BINARY` / `UPDATE BINARY`，透明 EF、偏移和 SFI。
3. `READ RECORD` / `UPDATE RECORD`，线性定长 EF、record number/current/SFI。
4. `STATUS` 与 `GET RESPONSE`；T=0 的 `61xx`，主机侧 `6Cxx` 重试。
5. `VERIFY PIN`：PIN1 重试计数和访问条件；ADM 仅用于发行侧更新。
6. `AUTHENTICATE`：CLA 按 TS 31.101/102 221，INS=`88`，P1=`00`，P2=`81`（3G/EPS/5G context）。
   - 输入：`10 <RAND[16]> 10 <AUTN[16]>`，共 34 B。
   - 成功（不开 GSM Access service n°27）：`DB 08 <RES[8]> 10 <CK[16]> 10 <IK[16]>`，共 44 B。
   - 同步失败：`DC 0E <AUTS[14]>`；MAC 不匹配：`9862`。
   - 只有选择并激活 USIM ADF、且 PIN 已验证才可执行（TS 31.102 §7.1.1）。

阶段 1 不声明 USAT/CAT、GBA、ISIM、SUCI、TUAK 或额外逻辑通道；相应服务位不得标为 available。

### 4.2 MF 与 ADF USIM 文件

| 位置 | 首版文件 | 说明 |
|------|----------|------|
| MF `3F00` | `EF.DIR 2F00`、`EF.ICCID 2FE2`、`EF.PL 2F05`、`EF.ARR 2F06` | EF.DIR 至少含一条 USIM AID 记录；ICCID 为 10 B BCD |
| MF | `DF.TELECOM 7F10` | 首版可只承载需要兼容的 telecom EF，不声明完整电话簿/SMS |
| ADF USIM `7FFF` | `EF.LI 6F05`、`EF.ARR 6F06`、`EF.IMSI 6F07` | IMSI 为 9 B；首版 READ 访问 PIN |
| ADF USIM | `EF.Keys 6F08`、`EF.KeysPS 6F09` | 各 33 B，认证后更新 KSI/CK/IK；不能存放或泄露长期 K |
| ADF USIM | `EF.UST 6F38` | 服务位必须严格对应实际实现；service n°33 按规范置 1 |
| ADF USIM | `EF.SPN 6F46`、`EF.AD 6FAD` | SPN 对应 service n°19；EF.AD 的 MNC 长度必须与 IMSI 编码一致 |
| ADF USIM | `EF.ACC 6F78`、`EF.FPLMN 6F7B`、`EF.LOCI 6F7E`、`EF.PSLOCI 6F73` | 基本接入控制、位置与 PS 位置文件 |
| ADF USIM | `EF.PLMNwAcT 6F60`、`EF.OPLMNwAcT 6F61`、`EF.HPLMNwAcT 6F62` | 分别对应 service n°20/42/43；未实现对应服务则不放置、不声明 |
| ADF USIM | `EF.EHPLMN 6FD9` | 对应 service n°71，自有测试网建议显式配置 |
| LTE（service n°85） | `EF.EPSLOCI 6FE3`、`EF.EPSNSC 6FE4` | 仅在声明 EPS Mobility Management Information 时提供并维护 |
| Telecom（按服务启用） | `EF.MSISDN 6F40` | 仅当 service n°21 置位；linear-fixed 记录 |

首版不建议声明 phonebook、SMS、GSM Access、USAT、5GS、SUCI 等服务。这样可避免终端进入尚未实现的路径；不能用“复制一张全服务 UST”的方式掩盖缺功能。

## 5. 资源记账

阶段 0 安装期新增 128 B 响应缓冲与 4×16 B Milenage scratch（瞬态优先、持久回退），AESKey 和 AES-ECB Cipher 各一份；命令路径不分配。`AllocationCensusTest` 上限因此由 253/47/62 调整为 **258/52/64**，理由同步记录在 `docs/specs/common/risks.md` §2。

jcsl 的 platform probe 返回 transientReset/Deselect 各 5256 B、maxCommit 1016 B；这些值**不能代替 J3R180 资源结论**。USIM 独占部署后的真卡资源与 Milenage timing 已在 §6 实测记录。

## 6. 真卡（J3R180，独占部署）实测

经明确授权后，原 card42 EMV/eMRTD 实例与包已清除，当前卡上只有 `card42.common` 与
`card42.usim`（release CAP），USIM 实例带 `CardReset`。ISD/GP/NXP 平台包与 SCP 密钥未改动。

| 项目 | 实测结果 |
|------|----------|
| 独占安装 | `card-usim-install`（release）LOAD common + USIM、CREATE 标准 USIM 实例成功 |
| 复位默认选中 | `make test-usim-card`：复位后不选 ISD/AID，`SELECT 3F00` → `9000` + MF FCP |
| MF/ICCID 与 AID/FCP | 全部通过（含右截断 AID、EF.ICCID 内容与偏移读、未知 FID `6A82`） |
| 短 Le / `61xx` | 原始 PC/SC（pyscard）实测：`SELECT AID Le=04` → 4 B + **`612D`**，`GET RESPONSE Le=00` → 45 B + `9000`；JDK/PCSC 路径则自动拼成完整 FCP |
| `6Cxx` 与无 Le | `Le=05` → `6C09`，主机重试 `Le=09` → 9 B + `9000`；case-1（无 Le）同样 9 B + `9000` |
| Milenage | release CAP 全部 **20/20** 向量一致，20 组平均 **106.26 ms/组**（含 APDU 往返；远低于终端认证超时量级） |
| 平台资源（真卡 probe） | `persistent(raw)=0x7FFF`（short 饱和）、`transientReset=3764`、`transientDeselect=3760`、`maxCommit=5120` |

实测同时暴露并修复了一个**主机公共传输层缺陷**：`Terminal.withLe` 用 `getNe() >= 0`
判断是否存在 Le，而 `CommandAPDU(ne=0)` 实际是**无 Le 的 case-1 APDU**，导致重试时把
P2 改写成 Le、形成 `6C09` 死循环。现已改为仅在 `getNe() > 0` 时替换 Le，否则追加，
并在 `TerminalT0Test` 增加 case-1 / case-3 回归用例（`make test-unit` 3302/3302）。

### 6.1 接触 ICC 槽复测（2026-12-01）

卡移到 ACR1581 的 ICC 接触槽后，`make test-usim-card CARD_HOST=pcsc:1` **全部通过**：
复位默认 MF/ICCID、USIM AID/FCP、20/20 Milenage、`6C09` 重试与 case-1 均正常。
20 组 Milenage 平均 **112.04 ms/组**，probe 为 `protocol=0x01`、transient 3764/3760 B、
maxCommit 5120 B。

但这里实测到的是 **T=1**，不是 T=0：

- 接触 ATR 为 `3B D5 18 FF 81 91 FE 1F C3 80 73 C8 21 10 0A`，TD(1)=`81`、TD(2)=`91`，
  只宣告 T=1；它与此前 PICC 的 ATR 不同。
- 强制 `t.connect("T=0")` 失败（`javax.smartcardio.CardException: connect() failed`）。
- 因此不能把本项写成“T=0 已验证”，也不能声称当前 OS/接口配置同时开放 T=0 与 T=1。

ETSI TS 102 221 §7 的规定是：**终端必须支持 T=0 与 T=1，UICC 可支持 T=0、T=1 或两者**。
所以当前 **T=1-only 卡片配置本身不违反 UICC 传输要求**，也不是本项目的 No-Go 证据。

**2026-12-01 验收决定：按 T=1-only 基线通过阶段 0。** 构建、模拟器、真卡 PICC 与接触 ICC
的既定可行性项均通过；T=0 仅记为**当前卡型未覆盖配置**，不宣称已经验证。阶段 1 可以开始，
手机/Modem 的真实兼容性仍须在阶段 3/5 按机型验证；若后续更换开放 T=0 的卡，应补跑本套件。
