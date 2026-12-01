# USIM 阶段 1+2：文件系统、PIN、个性化与 AKA

本文是 USIM 当前实现的设计与实测记录（2026-12-01）。阶段 0 的平台证据见
[`phase0.md`](phase0.md)。

## 1. 范围

已实现（无 `uicc.*` 依赖）：

- MF/ADF/DF 文件树与选择状态机、FCP `62`、SFI 与 path 选择；
- 透明 EF 与 linear-fixed EF 的 READ/UPDATE、记录模式（ABSOLUTE/CURRENT/NEXT/PREVIOUS）；
- `STATUS`、`GET RESPONSE`（含短 Le 的 `61xx` 续传）；
- `OwnerPIN` 的 PIN1/PIN2/ADM、重试计数、FCP PIN Status 与访问条件（ALW/PIN/ADM/NEVER）；
- GP `Personalization` + `STORE DATA` 的 DGI 个性化与 READY 生命周期；
- 3G/EPS/5G `AUTHENTICATE`（P2=`81`）：RAND/AUTN、MAC 校验、SQN 窗口、AUTS 同步失败、EF.Keys/KeysPS 更新。

未声明/不支持：USAT/CAT、GBA、ISIM、SUCI/TUAK、GSM 安全上下文（P2=`00` → `9864`）、
额外逻辑通道（本卡 ATR 只提供一个通道）、电话簿/SMS/5GS 服务位、扩展 APDU 需求。
`EF.ARR` 记录用于 FCP 的 `8B` 引用，访问条件目前由代码内静态 ACL 执行，未做完整 ARR 规则解释器。
`EF.EPSNSC` 暂为 2 条 54 B 记录，内容按不透明字节保存。

## 2. 文件树与访问控制

- MF `3F00`：`EF.DIR 2F00`（2×32 B 记录）、`EF.PL 2F05`、`EF.ARR 2F06`（2×32 B）、
  `EF.ICCID 2FE2`（10 B，READ ALW / UPDATE NEVER）、`DF.TELECOM 7F10`。
- ADF USIM `7FFF`：`EF.LI/ARR/IMSI/Keys/KeysPS/UST/SPN/AD/ACC/FPLMN/LOCI/PSLOCI/
  PLMNwAcT/OPLMNwAcT/HPLMNwAcT/EHPLMN/EPSLOCI/EPSNSC/MSISDN`。
- ACL 编码：`ALWAYS`、`PIN1`、`ADM`、`NEVER`。读 IMSI/UST/Keys 需 PIN1，EF.AD 为
  `READ ALW`（TS 31.102 §4.2.18）；写多数 EF 需 ADM；
  会话类文件（Keys/LOCI/PSLOCI/EPSLOCI/EPSNSC）按 PIN 更新。SELECT 或去选时只清除验证标志，
  **不重置 OwnerPIN 重试计数**，防止通过换应用绕过 PIN 锁定。
- FCP 顺序遵循 TS 102 221 Table 11.3/11.4：`82 83 84(A5) 8A 8B C6 80 81 88`。
  `8B` 指向 MF/ADF 的 EF.ARR 记录 1。

## 3. 个性化（DGI 与生命周期）

`UsimPerso` 只保留一个 ≤200 B 的 DGI 值缓冲，在 DGI 结束时一次性写入目标，避免半条记录。
`processData` 要求 `P2` 为连续块号，`P1.b8` 为末块；末块且强制项齐全才进入 READY。

| DGI | 含义 | DGI | 含义 |
|-----|------|-----|------|
| `E001` | ICCID（10 B） | `E011` | EF.PLMNwAcT |
| `E002` | IMSI（9 B） | `E012` | EF.OPLMNwAcT |
| `E003` | K（16 B，写一次不可读） | `E013` | EF.HPLMNwAcT |
| `E004` | OP（16 B，选中后派生 OPc） | `E014` | EF.EHPLMN |
| `E005` | OPc（16 B，可代替 OP） | `E015` | EF.EPSLOCI |
| `E006` | PIN1 | `E016` | EF.EPSNSC 记录（记录号+54 B） |
| `E007` | PIN2 | `E017` | EF.MSISDN 记录 |
| `E008` | ADM | `E018` | EF.LI |
| `E009` | 初始 SQNMS（6 B） | `E019` | EF.PL |
| `E00A` | EF.SPN | `E01A` | EF.DIR 记录 |
| `E00B` | EF.AD（含 MNC 长度） | `E01B` | EF.ARR 记录 |
| `E00C` | EF.UST | `E0FF` | FINALIZE（空值，必需） |
| `E00D` | EF.ACC |  |  |
| `E00E` | EF.FPLMN |  |  |
| `E00F` | EF.LOCI |  |  |
| `E010` | EF.PSLOCI |  |  |

> `@pin1`/`@pin2` 省略即禁用对应 PIN；默认 `sample.perso` 两者都存在。

READY 必需：K、OP 或 OPc、IMSI、ICCID、FINALIZE。`AUTHENTICATE` 还要求 PIN1 可访问
（已验证，或测试 profile 中已禁用）且
当前目录为 ADF USIM。`OP → OPc` 的 AES 派生**只在 SELECT 之后进行**，因为个性化回调运行在
Security Domain 上下文，调用 AES 会失败（本机实测 `6F00`）。

## 4. AKA 细节

- 输入：`10 <RAND[16]> 10 <AUTN[16]>`（34 B）。
- 输出成功：`DB 08 RES 10 CK 10 IK`（44 B，不含 Kc，因为 UST service 27 未声明）。
- 输出失步：`DC 0E AUTS`，其中 `AUTS = (SQNMS xor f5*(RAND)) || MAC-S`，AMF 全 0。
- MAC 不匹配：`9862`；上下文不支持：`9864`；未个性化/未选 ADF：`6985`；未验 PIN1：`6982`。
- SQN 管理：IND = SQN 低 5 位，32 项 SEQMS 数组；接受条件为 `SEQ > SEQMS(IND)`，并做
  `SEQ - SEQMS ≤ Δ (Δ = 2^28)` 的回绕保护（TS 33.102 Annex C.2.1/C.2.2）。
- 成功后写 `EF.Keys/EF.KeysPS = KSI || CK || IK`，KSI 在 1..7 循环。

## 5. 主机侧与 CLI

新增 `card42-usim.jar`（库）与 `card42-usim-cli.jar`：

- `codec/UsimCodec`：ICCID、IMSI、SPN、EF.AD、UST、PLMN 编解码；
  EF.IMSI 的 BCD 体按 3GPP TS 31.102 §4.2.2 含 odd/even 指示半字节
  （2026-12-02 阶段 3 修正，见 [`phase3.md`](phase3.md)）；
- `crypto/Milenage`、`crypto/UsimAuc`：主机侧参考与向量生成（含 AUTS）；
- `transport/UsimTerminal`：SELECT/READ/UPDATE/RECORD/VERIFY/AUTHENTICATE；
- `tools/UsimPersoExporter`：脚本 → GPPro 的 `<AID> <DGI-hex>` 输出；
- `cli/Main`：`terminal usim info|read|write|verify|auth`、`perso export|emit`。

```bash
make CARD_TARGET=j3r180 card-usim-install USIM_LOAD_COMMON=0
make CARD_TARGET=j3r180 card-usim-perso
java -jar build/deliverables/card42-usim-cli.jar terminal usim info -host=pcsc:1
java -jar build/deliverables/card42-usim-cli.jar terminal usim auth -host=pcsc:1
java -jar build/deliverables/card42-usim-cli.jar perso emit
```

样例 `perso/usim/sample.perso` 使用 PLMN 999/70 与 TS 35.208 Set 1 的 K/OP，仅用于自有测试网。

## 6. 验证结果

| 验证 | 结果 |
|------|------|
| `make test-unit-usim` | 106 项 USIM 检查通过（Milenage 全 20 向量、SQN 窗口、编解码、个性化流） |
| `make test-unit` | **3394/3394** 通过（含新增 USIM 套件与既有模块） |
| `make test-usim-sim` | `UsimFileSystemTest`、`UsimAkaTest`、`UsimPhase0Test` 全绿 |
| `make test-usim-card CARD_HOST=pcsc:1`（release，接触 ICC） | 三套全绿；20/20 Milenage，均值 **114.88 ms/组** |
| `make test-both-sim` | 既有 EMV+eMRTD 回归全绿 |
| CLI `terminal usim info/auth` | ICCID/IMSI/SPN/UST 读取与 AKA MATCH 成功 |

真卡 probe（release）：`transientReset=3758`、`transientDeselect=3744`、`maxCommit=5120`。

阶段 1 出口条件（模拟器套件 + 真卡个性化读回 + UST/AD 一致性）与阶段 2 出口条件
（真卡认证逐字节一致、MAC 错/失步/未验 PIN 异常路径）均已满足。
