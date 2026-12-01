# USIM 阶段 3：模拟器互操作记录

本文记录 **2026-12-02** 在 jcsl 上对 `card42-usim` 执行的阶段 3 互操作测试。
测试对端是一个独立实现的 USIM 主机协议栈（仅作为测试工具，不进入构建或交付物），
通过 AT modem 命令面与原始 APDU 两条路径访问同一张模拟卡。

> 范围：模拟器 + 第三方主机实现。没有连接真实 USB modem 或手机，因此
> 阶段 3.1 的硬件项与 3.3 的 modem/固件矩阵仍待实测。

## 1. 环境

| 项目 | 版本/配置 |
|------|-----------|
| 卡侧 | `card42-usim-jcsl-debug.cap`（本次修复后的构建），实例 AID `A0 00 00 00 87 10 02 FF FF FF FF 89 FF FF FF` |
| 模拟器 | Oracle Java Card Development Kit Simulator v26.0，jcsl，SCP03 keyset `SIM_*` |
| 主机实现 | 第三方 USIM 主机栈（pysim，commit `cc5d16a`），`tools/venv` Python 3.14 |
| 传输 | `ModemATCommandLink`（AT+CSIM）原样使用；另有 `AT+CRSM`/`AT+CIMI`/`AT+CCID`/`AT+CPIN` 冒烟脚本 |
| 个性化 | `perso/usim/sample.perso`（PLMN 999/70，IMSI `999700000000001`，ICCID `89997000000000000010`） |

### 1.1 部署路径说明

当前安装的 GlobalPlatformPro 快照 **26.11.29-SNAPSHOT 已不再包含 `--ng` 模拟器传输**，
`make sim-usim-install` 会报 `simulator is not a recognized option`。本次部署改用
Java Card SDK 自带的 **AMService**（`client/AMService/amservice.jar`），使用与
`config/simulator.mk` 相同的 SCP03 keyset 完成：

1. `LOAD` common CAP 与 USIM CAP；
2. `INSTALL` USIM 实例，权限 `DEFAULT_SELECTED`（GP CardReset，`0x04`）；
3. `INSTALL [for personalization]`（`80 E6 20 00`）后分块发送 STORE DATA（`80 E2 ...`）。

注意：新版 converter 输出的 `.cap` 是 ZIP 容器，AMService 必须用
`CAPFile.from(File)` 读取，不能把原始文件字节直接传给 `load(String, byte[])`。

### 1.2 AT 桥

`ApduBridge`（Java，socketprovider → jcsl）负责逐条 APDU；`atmodem.py` 在 pty 上实现
最小 TS 27.007 子集（`AT`/`ATZ`/`AT+CPIN?`/`AT+CPIN=`/`AT+CIMI`/`AT+CCID`/
`AT+CRSM`/`AT+CSIM`），把 `AT+CRSM` 展开为「SELECT 文件 + READ/UPDATE/STATUS」。
pysim 侧不做任何修改，直接把 pty 当作 `/dev/ttyUSB*` 使用。

## 2. 通过项

| 测试 | 结果 |
|------|------|
| pysim 卡型识别 | UICC；从 `EF.DIR` 读到 AID `A0000000871002FFFFFFFF89FFFFFF`，选择 ADF.USIM 成功 |
| FCP 解码 | MF、ADF、EF.ICCID、EF.DIR、EF.IMSI、EF.UST、EF.AD、EF.SPN、EF.ACC、EF.PLMNwAcT、EF.LOCI、EF.PSLOCI、EF.EPSLOCI、EF.EPSNSC、EF.MSISDN 的 `62` 模板、文件大小、记录长度、SFI、EF.ARR 引用与 PIN Status 均被正确解析 |
| EF.ICCID | `READ BINARY` 原始 `98990700000000000001`，pysim 解码 `89997000000000000010` |
| EF.DIR | 记录 1 解码为 application template，AID 正确；记录 2 为 FF 填充 |
| EF.IMSI | PIN1 验证后读 `08 99 99 07 00 00 00 00 10`，pysim 解码 `999700000000001` |
| EF.UST | 服务位 19/20/21/33/42/43/71/85 置位，其余清零；pysim 逐位解码正确 |
| EF.AD | `ms_operation_mode=normal_and_specific_facilities`，`mnc_len=2` |
| EF.SPN | `show_in_hplmn=true`，`spn="card42 USIM"` |
| 记录类 EF | EF.EPSNSC 记录长度 54（2 条）、EF.MSISDN 32 B/1 条；`READ RECORD` 与解码均通过 |
| PIN1 | `VERIFY` 正确 PIN → `9000`；未验 PIN 读 IMSI → `6982` |
| AKA | pysim `authenticate` 发送 `00 88 00 81`（`10 RAND 10 AUTN`），卡返回 `DB 08 RES 10 CK 10 IK`；RES/CK/IK 与 TS 35.208 Set 1（SQN=1）主机参考逐字节一致 |
| AT 冒烟 | `AT`、`AT+CPIN?`（`SIM PIN`→`READY`）、`AT+CCID`、`AT+CPIN="..."`、`AT+CIMI`、`AT+CRSM` 读 IMSI/ICCID、`AT+CSIM` SELECT/VERIFY/AUTHENTICATE 全部成功 |
| 项目回归 | 同一构建上 `UsimFileSystemTest`、`UsimAkaTest`、`UsimPhase0Test` 全绿；`make test-unit` 3400/3400；`make verify` 0 错 0 警 |

## 3. 发现并修复的问题

### 3.1 EF.IMSI 缺少 odd/even 指示半字节

修复前个性化写入 `08 99 79 00 00 00 00 00 F1`，pysim 的 `dec_imsi()` 返回 `null`。
按 3GPP TS 31.102 §4.2.2，BCD 主体的第一个半字节是 odd/even 指示（15 位 IMSI 的
指示位为 `9`），其后才是数字。修复后为：

```
08 99 99 07 00 00 00 00 10   -> 999700000000001
```

修改：`host/usim/codec/UsimCodec.java`；`UsimCodecTest` 增加与第三方实现一致的
`08 99 99 07 00 00 00 00 10` 断言及参考向量解码。

### 3.2 从 ADF 选择 MF 级 EF 触发 `6F00`

场景：已选择 ADF.USIM，再 `SELECT 2FE2`（EF.ICCID）时，`UsimFileSystem.selectByFid()`
通过 `file(currentDir.parent)` 查父目录；`file()` 只遍历 `all[]` 中的 EF，MF/ADF/DF.TELECOM
不在其中，导致空指针并表现为未捕获异常 `6F00`。真机/手机在选完 USIM 后读 ICCID 会走这条路径。

修复：新增 `directory(short fid)` 解析 MF/ADF/DF.TELECOM/其他 DF，父目录查找改用该函数。
`UsimFileSystemTest` 新增「从 ADF 选择并读取 EF.ICCID」回归用例，并在切回 MF 后重新选择 ADF。

## 4. 观察与未覆盖项

- **ADF 重选会重置 PIN 验证状态**：pysim-shell 在从 EF.IMSI 切到 EF.UST 等兄弟文件时
  会重新 `SELECT ADF.USIM`。按 TS 102 221 Table 11.2，P1=`04` 且 P2 b7-b6=`00` 是
  Activation/Reset，因此本次卡侧行为符合规范；测试中在每个 EF 前重新 `VERIFY PIN1`。
  真实 modem 通常在验证一次后保持 ADF 选中并用 FID 读多个文件，不受影响。
- **TERMINAL PROFILE 返回 `6D00`**：pysim 主动发送 `TERMINAL PROFILE` 时卡不支持该 INS。
  当前 UST 未声明 USAT/CAT 服务，按计划 CAT 范围外；若阶段 3 的硬件 modem 强制该命令，
  再实现最小接收与 `9000` 响应。
- **样例数据中的空 EF**：EF.MSISDN、EF.ACC、EF.PLMNwAcT/OPLMNwAcT 等为 FF/00 填充。
  数据业务不依赖这些值，但短信/显示名称等场景后续需要补个性化。
- **未提供/未声明的 EF**：EF.SMSP、EF.SMSS、GID1/GID2 等不存在；旧版 `pySim-read`
  会尝试读取并报错，这不影响基于文件模型的 `pySim-shell`。
- **旧版 `pySim-read.py` 不适合通用 UICC**：其 legacy 自动识别表只覆盖厂商卡，
  识别失败后回退到 TS 51.011 `SimCard`（CLA `A0`），因此不能作为本卡验收工具；
  本次文件访问以 `pySim-shell` 为准。
- **物理 modem/手机**：未接入真实 USB modem，AT 层是本地桥；3.1 的硬件项与 3.3 的
  modem 型号/固件矩阵仍待实测。
- **逻辑通道**：仍按阶段 0 结论限定 basic channel；本次测试未使用额外逻辑通道。
- **srsue 25.10**：其 PC/SC USIM 栈不主动 VERIFY PIN1；PIN1 禁用 profile 与
  srsRAN ZMQ 回环基线见 [`phase4.md`](phase4.md)。

## 5. 复现要点

1. 使用修复后的源码构建：`make card-usim`。
2. 在 jcsl 上部署并个性化（当前 GPPro 无 `--ng` 时用 AMService，见 §1.1）。
3. 启动 AT 桥（Java APDU bridge + pty AT 前端），记下它打印的 pty 路径，然后让 pysim 使用该 pty：

```bash
DEVPTS=/dev/pts/N            # AT 桥为本次会话创建的 pty
cd tools/pysim
PYTHONPATH=. ../venv/bin/python pySim-shell.py \
  --modem-device "$DEVPTS" --modem-baud 115200 --noprompt \
  -e "select ADF.USIM" -e "verify_chv 12345678" \
  -e "select EF.IMSI" -e "read_binary_decoded"
```

4. 同一构建上用项目套件回归：

```bash
SUITE_HOST=socket:localhost:<port> scripts/run-suite.sh \
  UsimFileSystemTest UsimAkaTest UsimPhase0Test
```
