# USIM 阶段 4：srsRAN ZMQ 回环与 srsue 互操作

本文记录 **2026-12-03** 使用 srsRAN 4G（srslte 25.10）对 card42-usim 的测试。
阶段 4 的目标是自有测试网端到端；本文先完成不依赖射频硬件的 ZMQ 回环基线，
再记录 srsue 通过 PC/SC 访问实卡的阻塞点。

## 1. 环境

| 项目 | 配置 |
|------|------|
| srsRAN | Arch `srslte 25.10-5`（`srsue` / `srsenb` / `srsepc`） |
| RF | `libsrsran_rf_zmq.so`，ZMQ 回环，`base_srate=23.04e6` |
| PLMN | MCC 999 / MNC 70，TAC 7，APN `internet` |
| HSS | `user_db.csv`：IMSI `999700000000001`，K `465b5ce8b199b49faa5f0a2ee238a6bc`，OP `cdc202d5123e20f62b6d676ac72cb318`，AMF `8000`，SQN `0` |
| USIM 基线 | `usim.mode=soft`（内置 USIM，仅用于验证网络） |
| 实卡 | ACS ACR1581 PICC/ICC 双界面读卡器；PICC ATR `3B 85 80 01 80 73 C8 21 10 0E` |

## 2. ZMQ 回环基线（soft USIM）

使用 `srsenb` + `srsepc` + `srsue` 的 ZMQ 虚拟射频，`srsue` 使用内置 soft USIM
（同一组测试凭证）。结果：

```text
Found Cell:  Mode=FDD, PCI=1, PRB=50, Ports=1, CP=Normal, CFO=-0.3 KHz
Found PLMN:  Id=99970, TAC=7
Random Access Complete.     c-rnti=0x46, ta=0
RRC Connected
Network attach successful. IP: 172.16.0.2
...
SPGW Allocated IP 172.16.0.2 to IMSI 999700000000001
UL NAS: Received Attach Complete
```

因此 EPC/eNB/ZMQ/PLMN/HSS 基线可用；后续只需把 `usim.mode=soft` 换成
`usim.mode=pcsc`，即可验证 card42-usim。

## 3. srsue 25.10 的 PC/SC 限制

srsRAN 25.10 的 `srsue/src/stack/upper/pcsc_usim.cc` 中：

```c
#define CHECK_SIM_PIN 0
```

`pcsc_usim::init()` 在 `CHECK_SIM_PIN=0` 时不会 VERIFY PIN1，而是直接读取
EF.IMSI 和 EF.AD。因此：

- 生产 profile（PIN1 enabled）会在读 IMSI 时得到 `6982`，srsue 初始化失败；
- 需要一个 **PIN1 禁用的测试 profile**：`perso/usim/sample-no-pin.perso`；
- 该 profile 让 EF.IMSI/EF.AD 在未 VERIFY 时也可读，并把 ADF FCP 的
  C6 PS_DO 的 bit 8 清零（PIN1 disabled）。

如果以后必须测试 PIN1 enabled 的真实 profile，需要从源码重建 srsue 并把
`CHECK_SIM_PIN` 改为 `1`（或在终端侧先完成 PIN 验证）。

## 4. 本轮的卡侧互操作修正

为兼容 srsue 的 PC/SC 主机栈，卡侧做了以下修正：

1. **case-3 响应**：SELECT/STATUS/AUTHENTICATE 无 Le 时返回 `61xx`，由
   GET RESPONSE 取回完整数据（ISO/IEC 7816-4 §5.3.4）。srsue 的
   `_select_file()` 和 `umts_auth()` 都按这个顺序处理。
2. **READ RECORD 长度探测**：`Le > recordLength` 时返回 `6C <recordLength>`；
   srsue 的 `get_record_len()` 依赖该状态字。
3. **EF.AD 访问条件**：READ 改为 `ALW`（3GPP TS 31.102 §4.2.18），
   不再要求 PIN1。
4. **PIN1/PIN2 禁用规则**：perso 省略 `@pin1`/`@pin2` 即禁用对应 PIN；
   默认 `sample.perso` 两者都存在，因此是 enabled。ADF FCP 的 C6 PS_DO=0x00，
   并通过 `pin1AccessGranted()` 判定访问条件。

模拟器回归：

```text
UsimPinDisabledTest                  PASS   # 部署 perso/usim/sample-no-pin.perso 后
UsimFileSystemTest / UsimAkaTest / UsimPhase0Test  PASS   # 默认 sample.perso
make test-unit                       3400/3400
make verify                          0 错 0 警
```

## 5. 实卡 / PICC 当前阻塞点

实卡曾在 ACR1581 **PICC** 口被 `pcsc_scan` 识别到 ATR
`3B 85 80 01 80 73 C8 21 10 0E`，但 PC/SC 连接失败：

```text
pcscd: Protocol T=0 requested but unsupported by the card
pcscd: Protocol T=1 requested but unsupported by the card
SCardConnect() Error powering up card: rv=SCARD_E_NOT_TRANSACTED
```

`pcscd` 重启后 PICC 口不再报告卡片（`Card: No`），需要把卡片重新放到 PICC
感应区。当前无法通过 PC/SC 访问实卡；直接运行 `srsue` 的 PC/SC 配置得到：

```text
Reading configuration file ue-pcsc.conf...
Failed to initialize USIM.
Error initializing stack.
```

因此还无法：

- 在实卡上部署 `sample-no-pin.perso`；
- 运行 `srsue --usim.mode=pcsc --usim.reader="... PICC ..."`；
- 验证实卡的 PIN1 禁用、AKA 与附着。

下一步需要物理确认 PICC 读卡；若 PICC 仍无法协商协议，则只能用 contact ICC
口或另一台 PC/SC 读卡器完成实卡部署与 srsue 接入。

## 6. 复现命令

```bash
# 1) 安装/构建 srsRAN 配置（示例文件来自 /usr/share/srsran/*.example）
D=/tmp/srsran-usim
mkdir -p "$D" && cd "$D"
cp /usr/share/srsran/{sib.conf.example,rr.conf.example,rb.conf.example,enb.conf.example,epc.conf.example,ue.conf.example} .
# 将 enb/epc 的 MCC/MNC 改为 999/70，ZMQ 端口按 ue.conf 示例配置；
# user_db.csv 写入 IMSI 999700000000001 与 sample K/OP。

# 2) soft USIM 基线
sudo srsepc epc.conf
sudo srsenb enb.conf
sudo srsue ue-soft.conf       # 应看到 Network attach successful. IP: 172.16.0.2

# 3) PIN1 禁用 profile + 实卡（待 PICC 可用）
#    - 部署 perso/usim/sample-no-pin.perso
#    - 复制 ue-soft.conf 为 ue-pcsc.conf，改：
#        [usim]
#        mode = pcsc
#        reader = ACS ACR1581 1S Dual Reader [ACR1581 1S Dual Reader PICC] 00 00
#    - sudo srsue ue-pcsc.conf
```
