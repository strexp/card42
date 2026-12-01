# card42 USIM 待办与实施计划 (TODO.usim.md)

> 本文件是 **USIM 模块的实施计划与待办**，目标场景为**自有测试网实验，最终让手机认卡**。
> - 系统当前设计与规范见 [`docs/specs/`](docs/specs/)（USIM 落地后新增 `docs/specs/usim/`）。
> - 参考标准与工具链版本见 [`tools/README.md`](tools/README.md)。
> - 其它模块待办见 [`TODO.emv.md`](TODO.emv.md) / [`TODO.emrtd.md`](TODO.emrtd.md)。
>
> 图例：`[ ]` 待办 · `[~]` 进行中 · `[!]` 阻塞/延后 · **范围外** = 本计划不实现
>
> **维护约定**：完成一项后从待办移除并记录到状态快照；改变系统行为、数据结构或命令语义时，
> 同步更新 `docs/specs/` 对应文档。

## 状态快照（2026-12-03，阶段 3 模拟器互操作、阶段 4 ZMQ 回环基线完成，实卡/PICC 待测）

- 阶段 0/1/2 基线见 [`docs/specs/usim/phase0.md`](docs/specs/usim/phase0.md) 与
  [`docs/specs/usim/phase12.md`](docs/specs/usim/phase12.md)：0.1/0.2 构建与 `make verify`、
  0.6 逻辑通道结论、0.9 最小命令/EF 清单、模拟器 0.3/0.4/0.5/0.7/0.8 以及真卡 T=1 基线均已通过。
- **阶段 3 模拟器互操作（2026-12-02）**：用独立第三方 USIM 主机栈（pysim，仅测试对端）
  经 AT modem 桥访问 jcsl 上的 card42-usim。`pySim-shell` 正确识别 UICC/ADF.USIM，
  解析 MF/ADF/EF FCP，读 ICCID/IMSI/UST/AD/SPN/ACC/PLMN/LOCI/PSLOCI/EPSLOCI/
  EPSNSC/MSISDN，PIN1 验证与 AKA（RES/CK/IK 对齐 TS 35.208 Set 1）全部通过；
  `AT+CPIN/+CCID/+CIMI/+CRSM/+CSIM` 冒烟通过。详见
  [`docs/specs/usim/phase3.md`](docs/specs/usim/phase3.md)。
- 互操作发现并修复两处卡侧/编码问题：
  1. EF.IMSI 缺少 TS 31.102 §4.2.2 的 odd/even 指示半字节（`08 99 79…` → `08 99 99 07…`）；
  2. 从 ADF 选择 MF 级 EF 时父目录查找空指针，表现为 `6F00`；新增 `directory()` 并加回归用例。
  `UsimFileSystemTest`/`UsimAkaTest`/`UsimPhase0Test` 在同一构建上全绿，
  `make test-unit` 3400/3400、`make verify` 0 错 0 警。
- **srsue 25.10 PC/SC 兼容（2026-12-03）**：srsue 的 `pcsc_usim.cc` 编译为
  `CHECK_SIM_PIN 0`，不会先 VERIFY PIN1；perso 规则简化为「省略 `@pin1`/`@pin2`
  即禁用对应 PIN」，新增 `perso/usim/sample-no-pin.perso`；FCP C6 PS_DO bit 8 清零。
  同时修正 case-3 响应（`61xx` + GET RESPONSE）、`READ RECORD Le>recordLength`
  （`6Cxx`）与 EF.AD READ ACL（`ALW`）。新增 `UsimPinDisabledTest`；模拟器通过。
- **阶段 4 ZMQ 回环基线（2026-12-03）**：srslte 25.10 的
  `srsepc` + `srsenb` + `srsue`（soft USIM）在 ZMQ 上完成 RACH/RRC/Attach，
  获得 `172.16.0.2`；PLMN 999/70、TAC 7、APN `internet`。详见
  [`docs/specs/usim/phase4.md`](docs/specs/usim/phase4.md)。
- **实卡/PICC 阻塞**：ACR1581 PICC 曾报告 ATR `3B 85 80 01 80 73 C8 21 10 0E`，
  但 PC/SC `SCardConnect` 失败（`Protocol T=0/T=1 requested but unsupported by the card`）；
  `pcscd` 重启后 PICC 显示无卡。需要重新放置实卡或改用 contact ICC/另一台读卡器，
  才能部署 PIN1 禁用 profile 并运行 `srsue --usim.mode=pcsc`。
- **工具链注意**：当前安装的 GPPro `26.11.29-SNAPSHOT` 已移除 `--ng`，
  `make sim-usim-install` 会失败（`simulator is not a recognized option`）。本次模拟器部署
  改用 Java Card SDK 自带的 AMService（同一 SCP03 keyset）完成 LOAD/INSTALL/个性化；
  在恢复带 `--ng` 的 GPPro 或把 AMService 路径纳入 `make` 之前，模拟器安装 target 仍不可用。
  **不要**通过删除 `--ng --simulator` 规避：classic GPPro 会回退 PC/SC 读卡器，
  可能误写真实卡片；详见 `docs/specs/common/toolchain.md` §4。
- 真卡（经授权的独占部署）：原 card42 EMV/eMRTD 已清除，当前仅 common + USIM（release）。
  `make test-usim-card` 全绿：复位默认 MF/ICCID、USIM AID/FCP、`612D`+GET RESPONSE、
  `6C09` 重试、case-1、20/20 Milenage（均值 **106.26 ms**）、transient 3764/3760 B、
  maxCommit 5120 B。详见 [`docs/specs/usim/phase0.md`](docs/specs/usim/phase0.md) §6。
- 同期修复主机 `Terminal.withLe` 的 case-1/case-3 Le 追加缺陷（`6C09` 死循环），
  `TerminalT0Test` 已加回归用例。
- **接触 ICC 槽复测通过，按 T=1-only 基线关闭阶段 0（2026-12-01 已确认）**：
  `make test-usim-card CARD_HOST=pcsc:1` 全绿，20/20 Milenage 均值 112.04 ms。
  接触 ATR 只宣告 T=1，强制 T=0 连接失败；TS 102 221 §7 允许 UICC 仅支持一种协议，
  因此 T=0 记为当前卡型未覆盖配置，不作为本路线阻断项。阶段 1 可以开始。

## 1. 目标、路线与范围

### 1.1 目标

1. 在本项目新增第三个业务模块 **USIM**，卡侧 + 主机侧 + 个性化 + 测试与现有 EMV/eMRTD 同构。
2. 在**自有测试网**（自有核心网 + 自有 RAN/小站）中完成附着/注册与数据业务。
3. 最终让**手机认这张卡**：不提示无 SIM/无效 SIM，可读 ICCID/IMSI，完成 PIN 流程并注册到自有测试网。

### 1.2 最终部署形态

- **最终卡上只安装 USIM 功能**：不为 EMV/eMRTD 共存做设计，不复用 `deploy/deploy.conf`（both 计划）。
- 阶段 0 前真卡上的 eMRTD LDS1 实例带 GP `CardReset`。经明确授权，原 card42 EMV/eMRTD 已在独占部署时删除，USIM 现已接管该角色；后续任何清理/重装仍须单独确认，不在默认 target 中隐式发生。
- 模拟器/开发期的共存仅作为测试便利，不作为交付目标。

### 1.3 技术路线（已确定的约束）

- 当前 J3R180 **没有 `uicc.jcre.* / uicc.jc.* / uicc.usim.*` 卡内运行时**（3GPP TS 31.130 / ETSI TS 102 241）。
  因此**不采用**基于 `uicc.*` 的标准 USIM applet 写法；`tools/` 中的 TS 31.130 附件只作协议对照，
  不作为构建依赖。
- 采用**无 `uicc.*` 依赖的自实现路线**：仅用 `javacard.framework.*` / `javacard.security.*` /
  `javacardx.crypto.*` + `card42.common`，自行实现 UICC 风格文件系统、命令集与 AKA。
- 本路线不保证任意商用手机/现网兼容；兼容范围以本计划的实测矩阵为准。

### 1.4 范围外（本计划不实现）

- EMV/eMRTD/USIM 三应用同卡共存的产品化设计。
- eSIM/eUICC（SGP.22 RSP）、ISIM/IMS 语音、商用现网入网与生产级安全认证。
- 完整 USAT/CAT proactive 功能、TUAK（Keccak）、SUCI Profile A（X25519）——仅按需进入阶段 6。
- `tools/` 下第三方参考实现不进入交付物，也不被设计文档/源码注释引用（`tools/README.md` §1）。

## 2. 已确认事实（2026-11-30 只读探测，未写卡）

| 事实 | 证据 | 对本计划的影响 |
|------|------|----------------|
| 卡片为 NXP JCOP CJ3R180，ATR `3B8580018073C821100E`，当前经 ACR1581 PICC 协商 T=1 | ATR/GP CPLC | T=1 可用；**T=0 未实测**（ICC 接触槽当时无卡），列入阶段 0 |
| `SELECT A0000000871002` / ISIM AID 均 `6A82` | 只读 APDU | 需自建 USIM 实例，无现成应用可复用 |
| 复位后不选 ISD 时 `SELECT 3F00` 回 `9000`，与当前 LDS1 的 `CardReset` 默认选中实现一致；选择 ISD 后同类 MF 级命令回 `6A86` | 只读 APDU | **MF 级仿真的关键机制在真卡上成立**；最终须由 USIM 独占默认选中，且手机流程不应先选 ISD |
| `openLogicalChannel()` 失败，卡回 `6985` | PC/SC | 逻辑通道能力存疑，须阶段 0 定位；若平台不支持，须确认目标 modem/手机只用 basic channel |
| CLA `00/40/60/80/A0/C0` 的 SELECT 均能到达当前选中 applet | 只读 APDU | JCRE 不拦截这些 CLA，applet 可自行实现 interindustry/proprietary 命令 |
| AlgTest：AES-128 ECB/CBC、3DES、SHA-1/SHA-256、SecureRandom、`OwnerPIN` 均可用；无原生 HMAC/MD5/SHA-3/XDH | `tools/AlgTest_dist_1.8.4/` 记录 | **Milenage（纯 AES-128）可行**；5G RES* 所需 HMAC-SHA-256 需软件封装；TUAK/SUCI-A 成本高 |
| AlgTest：持久约 138540 B、瞬态约 4 KB、`getMaxCommitCapacity` 5120 B、APDU in/out 252 B | 同上 | 最小 USIM 文件集与密钥规模足够；仍需在 USIM 独占部署后复测 |
| `tools/` 中现有读卡脚本会把部分 `6xxx` 误判为成功 | 只读运行 | 不作为验收依据；验收统一由 `host/usim` CLI 与测试套件给出 |

## 3. 模块与交付物规划

| 交付物 | 位置 | 说明 |
|--------|------|------|
| USIM 卡侧 CAP | `card/usim/` | `card42.usim`，仅依赖 `card42.common`；实例 AID 以 `A0000000871002` 为前缀（完整 AID 按 ETSI TS 101 220 / 3GPP TS 31.102 规划），package/class AID 沿用 `CARD42_RID` 私有派生规则 |
| USIM 主机库 + CLI | `host/usim/`（`cli/` 为 CLI） | 文件模型与编解码（IMSI/ICCID/SPN/PLMN+AcT/EF.AD）、`UsimTerminal`、AKA 主机侧参考、perso exporter |
| 测试 | `test/usim/` | 纯 JVM 单测 + 模拟器/真卡集成套件 |
| 个性化 | `perso/usim/` | 测试 IMSI/ICCID/Ki/OPc/PIN/SQN/SPN/MSISDN 样例（仅公开测试值） |
| 部署 | `deploy/deploy-usim.conf` | **独立 USIM 计划**，默认实例带 `CardReset` |

构建/部署/测试沿用现有形状，新增而不改变既有 target 语义：

```
make CARD_TARGET=j3r180 card-usim            # 生成 card42-usim-j3r180.cap（debug+release）
make sim-usim-install / sim-usim-perso
make card-usim-install / card-usim-perso     # 真卡写操作，执行前单独确认
make test-unit-usim / test-usim-sim / test-usim-card
```

卡侧建议结构：`applet/`（`UsimApplet`、安装参数、`CardReset`/MF 分支）、`fs/`（MF/DF/EF 树、透明与线性定长记录、FCP、当前文件指针）、`command/`（SELECT/READ/UPDATE/STATUS/VERIFY/AUTHENTICATE）、`auth/`（Milenage、SQN/AMF、AUTS）、`perso/`、`constants/`。
**单实例同时承载 MF 与 ADF USIM**，避免跨实例共享当前文件/PIN 状态；SELECT by AID 进入 ADF，SELECT `3F00` 回到 MF。

## 4. 阶段计划

### 阶段 0 —— J3R180 可行性验证（**已通过：T=1-only 基线**）

> 目的：在投入完整实现前，证明"无 `uicc.*` 的 USIM 仿真"在这张卡上**能构建、能安装、能被默认选中、能完成认证**。
> 原则：模拟器先行；真卡写操作（LOAD/CREATE/DELETE/STORE DATA）逐项单独确认，优先备用卡。

- [ ] 0.11 **后续若更换开放 T=0 的卡/配置**：补跑 `make test-usim-card`，将 T=0 的显式两段响应、
  Milenage timing 与资源 probe 补入 `docs/specs/usim/phase0.md`；当前 T=1-only 基线不再阻塞阶段 1。

**阶段 0 出口（全部满足才进入阶段 1）**：0.2–0.5、0.7 通过；0.6 有明确结论与规避方案；0.8 证明资源足够；0.9 形成书面最小命令/EF 清单。
**2026-12-01 出口修订**：当前卡只开放 T=1，按 TS 102 221 §7 允许的 T=1-only 卡型验收；
T=0 移入 0.11 后续补测项，不影响本次出口。
**No-Go 条件**：无法在不依赖 `uicc.*` 的前提下于复位后提供 MF/ICCID；或活动传输协议下认证/读文件无法在终端超时内完成；或资源不足以容纳最小文件集。

### 阶段 1 —— 文件系统、选择与 PIN（**已完成**）

已完成 1.1–1.6：MF/ADF/DF 文件树、FCP/SFI/path、透明与 linear-fixed EF、STATUS/GET RESPONSE、
OwnerPIN 与访问条件、host/usim 编解码与 CLI、GP 个性化与 READY 生命周期。
模拟器套件全绿，真卡可完成个性化与读回，UST/EF.AD 与实际能力一致。详见
[`docs/specs/usim/phase12.md`](docs/specs/usim/phase12.md)。

### 阶段 2 —— AKA 认证（**已完成**）

已完成 2.1–2.3：标准 AUTHENTICATE（P2=81）、SQN/AMF 与 32 项窗口、AUTS、K/OPc 策略、
SQN 持久状态、主机 AuC 参考与跨实现比对；TS 35.208 全 20 组向量在模拟器与真卡通过，
MAC 错/失步/未验 PIN 等异常路径均验证。2.4 GSM 上下文按范围外处理（P2=00 → 9864）。

### 阶段 3 —— Modem 互操作

- [~] 3.1 USB modem AT 冒烟：识卡、读 IMSI/ICCID、PIN、`+CRSM/+CSIM` 访问文件与认证。
  **模拟器 AT 层已完成**（`AT+CPIN?/AT+CPIN=/AT+CIMI/AT+CCID/AT+CRSM/AT+CSIM`，
  含 PIN 与 AKA）；**真实 USB modem 硬件待接入**。
- [~] 3.2 按实测修正 FCP 字段、记录长度、状态字、Le 处理、EF 缺漏与 CAT 初始化行为（若终端强制 TERMINAL PROFILE，先实现最小接收与规范响应）。
  **模拟器互操作已完成**：FCP/记录长度/SFI/Le/状态字被第三方主机栈正确解析；
  已修正 EF.IMSI odd/even 指示、ADF→MF EF 选择 `6F00`、case-3 `61xx`、
  `READ RECORD` 的 `6Cxx` 与 EF.AD `READ ALW`；新增 PIN1 禁用 profile。
  `TERMINAL PROFILE` 仍回 `6D00`，待硬件 modem 证明需要后再实现最小 CAT 接收。
- [~] 3.3 形成 modem 兼容性记录（型号/固件/所需额外 EF 与命令）。
  **模拟器 + 第三方主机栈记录已写入** [`docs/specs/usim/phase3.md`](docs/specs/usim/phase3.md)；
  物理 modem/手机型号与固件矩阵待阶段 4/5 实测补充。

**出口**：modem 不报无 SIM/无效 SIM，能读 IMSI/ICCID 并完成认证命令；为阶段 4 扫清卡侧问题。

### 阶段 4 —— 自有测试网端到端

- [~] 4.1 核心网（如 Open5GS EPC/5GC）与 RAN 就绪；HSS/UDM 配置与卡一致的 IMSI/Ki/OPc/SQN、PLMN、APN/DNN。
  **srsRAN 25.10 ZMQ 回环已就绪**：srsepc + srsenb + srsue，PLMN 999/70、TAC 7、
  APN `internet`，HSS 使用样例 IMSI/K/OP。
- [~] 4.2 **先用一张已知可用的可编程 USIM 打通网络基线**，再替换为 card42-usim，避免把网络问题误判为卡问题。
  **soft USIM 基线已通过**（Attach 成功，IP `172.16.0.2`）；card42-usim 实卡受
  PICC PC/SC 协议协商阻塞，待重新放置实卡后重跑。
- [~] 4.3 附着/注册、认证向量交换、PDN/PDU 会话建立、ping/iperf 数据验证。
  soft USIM 已完成附着/默认承载；card42-usim 的 AKA/PDN 待实卡 PICC 可用后验证。
- [ ] 4.4 合规：屏蔽环境/衰减/授权频段，避免干扰公网。

**出口**：card42-usim 在自有测试网完成注册与数据业务，日志中认证一次通过（无持续重同步）。

### 阶段 5 —— 手机认卡

- [ ] 5.1 物理与电气：2FF/3FF/4FF 形态或转接、触点、工作电压 Class、ATR/速率；先用阶段 3 已通过的 modem 结论做对照。
- [ ] 5.2 目标机型逐台验证：识卡、SIM 状态页 ICCID/IMSI/SPN、PIN 解锁、注册自有测试网、移动数据（短信按网络能力）。
- [ ] 5.3 建立机型/基带/系统版本兼容矩阵；对强制 USAT、ISIM、逻辑通道的机型记录差距并决定是否进入阶段 6。

**出口（最终目标）**：至少一台目标手机认卡并注册到自有测试网，功能与阶段 4 的 modem 结果一致。

### 阶段 6 —— 按需增强与工程化

- [ ] 6.1 按需：USAT 最小子集、逻辑通道（若平台支持）、5G AKA 的 RES*（软件 HMAC-SHA-256）、SUCI Profile B（P-256）、完整 `EF.ARR` 访问规则。
- [ ] 6.2 工程化：release CAP、`make verify`、全量回归、性能与 NVM 磨损报告。
- [ ] 6.3 文档：新增 `docs/specs/usim/`、更新 `README.md`/`docs/specs/README.md`/`tools/README.md` 的模块与规范基线。

## 5. 风险与缓解

| 风险 | 影响 | 缓解 |
|------|------|------|
| 无 `uicc.*` 运行时 | 必须自实现文件系统/CAT，工作量与兼容风险高 | 阶段 0 先证 MF 仿真与默认选中；严格限定最小命令集 |
| 逻辑通道 `6985` | 部分手机/多应用场景失败 | 0.6 定位；优先 basic-channel-only 终端；不支持则列入机型限制 |
| T=0 未实测 | 手机常用 T=0，可能直接不识卡 | 0.5 在接触 ICC 槽先行验证 `61xx/6Cxx` |
| 默认选中冲突 | 复位后 MF 被旧应用占用 | 最终只装 USIM；清理步骤需单独确认 |
| 机型差异大 | 某台手机成功不代表普遍成功 | 先 modem 后手机；参考 USIM 对照；维护兼容矩阵 |
| 认证超时 / NVM 磨损 | 掉注册、卡片寿命下降 | 0.7 计时；SQN 写策略与事务；release 复测 |
| 测试网与卡问题混淆 | 定位困难 | 4.2 强制先用参考 USIM 建立网络基线 |
| 频谱合规 | 干扰公网 | 屏蔽/衰减/授权频段 |
| 密钥安全 | 测试卡被当生产卡使用 | 仅测试凭证；Ki 不可读；文档声明不用于商用现网 |
