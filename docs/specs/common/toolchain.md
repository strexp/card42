# 构建与工具链规范

## 1. 前置条件

- **完整 JDK**（须含 `bin/javac` 与 `bin/jar`）；JDK 21 与 25 均可用，headless JRE 不够。
- Oracle **Java Card Development Kit Tools** 与 **Simulator**，解压在 `tools/` 下；
  Makefile 自动探测 `tools/java_card_devkit_tools-bin-*` 与
  `tools/java_card_devkit_simulator-linux-bin-*`。
- [GlobalPlatformPro](https://github.com/martijno/GlobalPlatformPro) 于
  `/usr/share/java/globalplatformpro/gp.jar`：部署与个性化统一由它承担——模拟器走
  nextgen `--simulator` 传输（需含 NG 的 GPPro 构建），真卡走 classic PC/SC。建议锁定并
  记录版本（见 §4）。
- 参考标准与工具链版本的获取方式见 [`../../../tools/README.md`](../../../tools/README.md)。

## 2. 构建

```
make                 # debug + release CAP 两套 + 五个主机 jar（一次产出）
make card            # card-common + card-emv + card-emrtd + card-usim（各 debug + release）
make card-common     # 库 CAP（card42-common-jcsl.cap + card42-common-jcsl-debug.cap）
make card-emv        # EMV CAP（card42-emv-jcsl.cap + card42-emv-jcsl-debug.cap）
make card-emrtd      # eMRTD CAP（card42-emrtd-jcsl.cap + card42-emrtd-jcsl-debug.cap）
make card-usim       # USIM 阶段 0 CAP（card42-usim-jcsl.cap + card42-usim-jcsl-debug.cap）
make host            # host-common + host-emv + host-emrtd + host-emv-cli + host-emrtd-cli
make verify          # 校验全部（release + debug）export 文件
make TEST_CONTACTLESS=1   # 测试构建（EMV）
make CARD_TARGET=j3r180   # 构建 J3R180 目标（默认 jcsl）
make targets         # 打印 target 能力矩阵
make targets-check   # 校验 config/targets/*.mk
make clean           # 清理 build/
```

**交付物布局**：一次 `make` 把当前 target 的两套 CAP 平铺在 `build/deliverables/`。每个 CAP 都带
target 后缀（`jcsl` → `-jcsl`，`j3r180` → `-j3r180`），例如 `card42-common-jcsl.cap` /
`card42-emv-jcsl.cap` / `card42-emrtd-jcsl.cap`；debug 再加 `-debug`
（`*-jcsl-debug.cap` / `*-jcsl-debug.exp`）。两者复用同一批 `javac -g` 编译类，`.exp` 内容相同。
主机五个 jar 与目标无关，名字不变。中间转换产物在 `build/out/{debug,release}/`。
target 能力定义在 `config/targets/*.mk`，`make targets` 打印矩阵，`make targets-check` 校验全部配置。
**CAP_MODE**（`config/build.mk`，默认 `debug`）只决定 `sim-*` / `card-*` / `test-*` 部署与测试
哪一套 CAP，不出现在任何 target 名里，例如 `make CAP_MODE=release test-emv-sim`。CI `ci.yml` 三件 artifact（`card42-card`=release、
`card42-card-debug`、`card42-host`），`release.yml` 在 tag 上附到 draft release（生产下发 release，
排查用 `-debug`）。

交付物（生产三个 CAP + USIM 独立 CAP + 七个主机 jar），每模块 `javac -g` 编译一次、converter 转换两次：

- **库 CAP `card42-common`**：编译 `card/common` 到 `build/card/common/bin`；converter 用
  `build/card42common.conf`（debug，含 `-debug`）与 `build/card42common-release.conf`（release，
  **无 `-applet`**）生成 `card42-common-<target>.cap/.exp` 与
  `card42-common-<target>-debug.cap/.exp`。
- **EMV CAP `card42-emv`**：编译 `card/emv`（classpath 追加 common bin，含生成的
  `BuildConfig`）到 `build/card/emv/bin`；converter 用 `build/card42-emv.conf` /
  `build/card42-emv-release.conf`（`-exportpath <GPAPI>/exports23:<common 导出根>`，两个 `-applet`）。
- **eMRTD CAP `card42-emrtd`**：编译 `card/emrtd` 到 `build/card/emrtd/bin`；converter 用
  `build/card42-emrtd.conf` / `build/card42-emrtd-release.conf`（一个 `-applet`）。
- **USIM 阶段 0 CAP `card42-usim`**：编译 `card/usim` 到 `build/card/usim/bin`；converter 用
  `build/card42-usim.conf` / `build/card42-usim-release.conf`（一个私有 class AID，标准 USIM AID 在 INSTALL 时指定）。
- **主机七 jar**：`javac` 只用 JDK 编译 `host/common` → `card42-common.jar`；编译 `host/emv`
  中除 `cli/` 外的源码（cp common）→ `card42-emv.jar`（**库**，无 `Main-Class`）；编译
  `host/emv/cli`（cp common + emv 库）→ `card42-emv-cli.jar`（`Main-Class`
  `card42.host.emv.cli.Main`）；eMRTD 同法得 `card42-emrtd.jar`（库）与
  `card42-emrtd-cli.jar`（`Main-Class` `card42.host.emrtd.cli.Main`）；USIM 同法得
  `card42-usim.jar`（库）与 `card42-usim-cli.jar`（`Main-Class` `card42.host.usim.cli.Main`）。各 jar 的 Manifest 带
  `Class-Path: card42-common.jar`（CLI jar 另加对应库 jar），七 jar 同目录即可
  `java -jar card42-emv-cli.jar … <command> <subcommand>`；库 jar 不含 CLI，第三方应用可直接
  依赖 `card42-common.jar` + `card42-emv.jar` / `card42-emrtd.jar`。

`config/targets/<target>.mk` 是 target 定义的唯一来源，只包含 CAP 后缀与“已验证并启用”的平台
能力。`CARD_TARGET` 选择其中一个文件，`mk/cap.mk` 据此生成
`build/gen/card42/{emv,emrtd}/TargetConfig.java`；`card42.common` 仍保持 target 无关。
能力值为 `true` 表示该 target 已实测且本次构建启用，`false` 表示未验证/未启用，必须走可移植
回退路径。当前 `DES_MAC_ALG3_NATIVE`：`jcsl=false`（模拟器不实现该原生 MAC，走手工 Alg3）；
`j3r180=true`（`RetailMac` 使用 `Signature.ALG_DES_MAC8_ISO9797_1_M2_ALG3`，失败仍回退手工路径）。
DDA/CDA 的 ISO 9796-2 签名在安装期创建，J3R180 已由探针确认原生可用。

`make verify` 对当前 target 的 release + debug 共八个 `.exp` 跑 `verifyexp.sh`；`carddump` 业务 `Import.cap` 可见
`card42.common` 的 package AID（`43 41 52 44 42 00`）。

部署计划（见 §4/§5）：`deploy.conf`（both）、`deploy-emv.conf`（EMV 生产）、
`deploy-emv-test.conf`（EMV 测试实例 04/06/08）、`deploy-emrtd.conf`（eMRTD LDS1/LDS2）、
`deploy-usim.conf`（独立 USIM 阶段 0，无个性化步骤）。

`TEST_CONTACTLESS=1` 重新生成 `build/gen/card42/emv/BuildConfig.java`
（`ALLOW_CONTACTLESS_ON_CONTACT`），仅在值变化时改写。

## 3. 配置

可调默认值在 `config/*.mk`，每类一个文件：

| 文件 | 内容 |
|------|------|
| `config/build.mk` | 输出目录、四个源码目录（`CARD_COMMON_DIR`/`CARD_EMV_DIR`/`CARD_EMRTD_DIR`/`CARD_USIM_DIR`）、`TEST_CONTACTLESS`、`CAP_MODE` |
| `config/toolchain.mk` | `JAVA_HOME`、`JAVA`、`JAVAC`、`JAR`、`JAVAC_RELEASE` |
| `config/target.mk` | `JC_TARGET`/`JC_API_VERSION`、`CARD_TARGET` 选择与能力校验 |
| `config/targets/*.mk` | 每个 target 一个文件：CAP 后缀与已验证/启用的能力 |
| `config/externals.mk` | Java Card SDK、GlobalPlatform API、GPPro jar |
| `config/ids.mk` | 统一 RID、common/EMV/eMRTD/USIM package/applet 名与 AID、package 版本 |
| `config/simulator.mk` | 模拟器端口、SCP03 keyset、PIN、部署计划、`GP_SIM` |
| `config/card.mk` | 真卡 GPPro 参数（`GP_ARGS`、`GP_PERSONALIZE`、`CARD_NEW_*`）+ eMRTD LDS1 与 USIM 实例安装权限 |

构建规则在 `mk/*.mk`，每类一个文件：`paths`（派生路径/源码清单）、`cap`（生产三个 CAP + USIM 阶段 0 CAP，debug+release）、
`targets`（target 矩阵与校验）、`host`（五个 jar）、`sim`（模拟器生命周期）、`deploy`（模拟器/真卡安装与个性化）、
`test`（集成矩阵）、`unit`（纯 JVM 单测）。顶层 `Makefile` 只做配置 include、聚合 `all`/`clean`/`help`。

覆盖优先级（递增）：分类默认值 < `config/local.mk`（复制 `config/local.mk.example`，
gitignore，用于私密密钥）< 环境变量 < 命令行，如 `make JAVA_HOME=/path/to/jdk`。

主要变量：

| 变量 | 默认 | 说明 |
|------|------|------|
| `JAVA_HOME` | `/usr/lib/jvm/java-21-openjdk` | 完整 JDK |
| `JAVAC_RELEASE` | `8` | applet 类的 `javac --release` |
| `JC_HOME_TOOLS` / `JC_HOME_SIMULATOR` | 自动探测 | Java Card 工具/模拟器 |
| `JC_TARGET` / `JC_API_VERSION` | `3.0.5` | converter 目标 / `api_classic-<v>.jar` |
| `CARD42_RID` | `0x43:0x41:0x52:0x44:0x42` | 统一私有 RID（CARDB） |
| `COMMON_PACKAGE_NAME` / `COMMON_PACKAGE_AID` | `card42.common` / `…:00` | 库 package |
| `PACKAGE_NAME` / `PACKAGE_AID` | `card42.emv` / `…:01` | EMV package |
| `APPLET_CLASS` / `APPLET_AID` | `card42.emv.PaymentApplet` / `…:01:01` | 支付 applet |
| `DIRECTORY_CLASS` / `DIRECTORY_AID` | `card42.emv.DirectoryApplet` / `…:01:03` | 目录 applet |
| `EMRTD_PACKAGE_NAME` / `EMRTD_PACKAGE_AID` | `card42.emrtd` / `…:02` | eMRTD package |
| `USIM_PACKAGE_NAME` / `USIM_PACKAGE_AID` | `card42.usim` / `…:03` | USIM 阶段 0 package；标准 USIM AID 仅在 INSTALL 时使用 |
| `EMRTD_CLASS` / `EMRTD_AID` | `card42.emrtd.EmrtdApplet` / `…:02:01` | eMRTD applet |
| `TEST_CONTACTLESS` | `0` | `1`=允许非接触实例在接触接口被选中 |
| `CARD_TARGET` | `jcsl` | 目标 profile：选择 `config/targets/<target>.mk`；决定已验证/启用的能力与 CAP 名后缀（`-jcsl`/`-j3r180`） |
| `CAP_MODE` | `debug` | 部署/测试消费的 CAP 变体（`debug`/`release`）；`make` 始终产出两套 |
| `DEPLOY_CONF` | `deploy/deploy-emv.conf` | EMV 生产实例 |
| `DEPLOY_EMV_TEST_CONF` | `deploy/deploy-emv-test.conf` | EMV 测试实例 |
| `DEPLOY_EMRTD_CONF` | `deploy/deploy-emrtd.conf` | eMRTD LDS1/LDS2 实例 |
| `DEPLOY_BOTH_CONF` | `deploy/deploy.conf` | both 矩阵 |
| `EMV_PERSO_KEYS` | `perso/emv/sample.perso.sda.keys` | 示例 SDA 密钥档案（两脚本共用） |
| `SIM_EMV_PERSO_SCRIPT` | `perso/emv/sample-test.perso` | EMV 模拟器个性化脚本（生产 + 测试实例） |
| `SIM_BOTH_EMV_PERSO_SCRIPT` | `perso/emv/sample.perso` | both 模拟器 EMV 脚本（仅生产实例 + DDA） |
| `CARD_EMV_PERSO_SCRIPT` | `perso/emv/sample.perso` | 真卡个性化脚本（仅生产实例，含 DDA/CDA） |
| `BUILD_DIR` | `build` | 输出目录 |
| `SIM_PORT` | `9025` | 模拟器端口 |
| `SIM_KVN` / `SIM_ENC_KEY` / `SIM_MAC_KEY` / `SIM_DEK_KEY` | `01` / `1111…` / `2222…` / `3333…` | SCP03 keyset |
| `SIM_GLOBAL_PIN` / `SIM_PIN_TRIES` | `000000000000` / `03` | 模拟器 GP PIN |
| `GP_JAR` | `/usr/share/java/globalplatformpro/gp.jar` | GPPro（sim + 真卡） |
| `GP_SIM` | `--ng --simulator localhost:$(SIM_PORT) --key-…` | 模拟器 GPPro 参数（nextgen + `SIM_*` keyset） |
| `GP_ARGS` | 空 | 真卡每次 `gp` 的额外参数（classic PC/SC，不加 `--ng`） |
| `GP_PERSONALIZE` | `0` | 真卡安装时追加 `INSTALL [for personalization]` |

## 4. 模拟器

模块关键字 `<mod>` = `emv` | `emrtd` | `both`（`both` 即公共矩阵）；部署/个性化/测试目标对三个关键字
同形。`CAP_MODE`（默认 `debug`）决定部署/测试 `-debug` 还是 release CAP；`CARD_TARGET` 选择
`config/targets/<target>.mk`，决定已验证/启用的能力与 CAP 名后缀。模拟器矩阵使用默认
`CARD_TARGET=jcsl`（产物 `*-jcsl.cap`）；真卡矩阵用 `CARD_TARGET=j3r180` 构建并部署
`*-j3r180.cap`。

```
make test-emv-sim / test-emrtd-sim            # 各模块：部署 + 个性化 + 全部 suite
make test-both-sim                            # both 矩阵：EMV + eMRTD 共存（单次部署）
make test-emv-sim-run S=<Suite>               # 部署 + 个性化 + 单个 EMV suite（默认 EmvFlowTest）
make test-emrtd-sim-run S=<Suite>             # 同上（eMRTD）
make test-emv-card / test-emrtd-card / test-both-card   # 真卡：各模块 suite（见 §5/§6）
make sim-emv-install / sim-emrtd-install / sim-both-install    # 启动 + 加载 CAP + 创建实例
make sim-emv-perso / sim-emrtd-perso / sim-both-perso          # 个性化（STORE DATA）
make sim-stop                                 # 停止模拟器
make test-unit                                # 纯 JVM 单测（无需模拟器）
```

`make test-both-sim` = 单次共存部署跑生产 EMV suite（`BOTH_EMV_SUITES` = `EmvFlowTest`/
`ContactKernelTest`/`DirectoryTest`/`OnlineClosedLoopTest`/`TerminalCliTest`；这些只用生产实例，
测试实例 04/06/08 未部署，故 `BoundaryTest`/`LogTest`/`VelocityTest`/`AesFlowTest` 不在此矩阵）+
全部 `EMRTD_SUITES`。`make test-emv-sim` 先跑
`EMV_SUITES`（其末项 `IssuerScriptTest` 会 block 整卡），再**重启模拟器**、重新部署与个性化后跑
`CardBlockTest`（CSU 卡级 block 路径，不可逆，须全新卡；故为 `test-emv-sim` 的第二阶段，而非独立
target）。加 `TEST_CONTACTLESS=1` 走非接触流（经 PPSE）。

`make test-emrtd-sim`：`sim-emrtd-install` + `sim-emrtd-perso`（加载 `card42-common` +
`card42-emrtd`，创建 `A0000002471001` 与 LDS2 DF，用 `EmrtdPersoExporter
-script=$(EMRTD_PERSO_SCRIPT)` 把 `perso/emrtd/sample-sha256.perso`
（默认；可换 `sample-sha1.perso`/`sample-ecdsa.perso`）的 DGI 序列经 GPPro `--store-data`
个性化样例护照），再跑 `EMRTD_SUITES`；这些 suite 从仓库根读取 PA 的 CSCA 夹具
`perso/emrtd/csca.crt`。

`make test-both-sim`：`sim-both-install` + `sim-both-perso`（加载三个 CAP，按 `deploy.conf` 创建 EMV +
eMRTD 实例，EMV 用 `perso/emv/sample.perso`（生产集 + DDA）、eMRTD 用 `perso/emrtd/sample-sha256.perso`），再跑
`BOTH_EMV_SUITES` 与 `EMRTD_SUITES`。

`make test-emv-sim-run S=<Suite>`（`S` 默认 `EmvFlowTest`）先执行 `sim-emv-install` +
`sim-emv-perso`（起模拟器、安装并个性化），再只运行指定的一个 suite，便于针对单个流程迭代调试；
`test-emv-sim` 按 `EMV_SUITES` 顺序把全部 suite 各起一个 JVM 运行。eMRTD 用
`test-emrtd-sim-run S=<Suite>`。

`make sim-<mod>-install` 安装步骤（个性化见 `sim-<mod>-perso`）：

1. 复制 `jcsl` 到 `build/sim/`，用 `Configurator.jar` 注入 SCP03 密钥（stock `jcsl` 不带初始
   SCP 密钥，必须先配置）。
2. 启动模拟器并等待就绪。
3. 用 GPPro（`$(GP_SIM)`）加载 CAP 并安装实例：`--load` **只加载**（不自动 install），再逐条
   `--create <instance> --applet <class> --package <PACKAGE_AID 的 hex 形式>`（`--create` 不从
   applet AID 推断 package——nextgen 与 classic 均如此，因为实例尚未进入注册表；须显式传入；
   GPPro 不认 `0x…:…` 写法，故用去前缀/冒号的 `PACKAGE_AID_HEX`）。
   - `sim-emv-install`：common+emv + `deploy-emv.conf` + `deploy-emv-test.conf`。
   - `sim-emrtd-install`：common+emrtd + `deploy-emrtd.conf`。
   - `sim-both-install`：common+emv+emrtd + `deploy.conf`，按 class AID 前缀选 emv/emrtd 的 package。
4. 个性化（SCP03）：
   - `sim-emv-perso`：`PersoExporter` 把 `$(SIM_EMV_PERSO_SCRIPT)`（默认 `perso/emv/sample-test.perso`，
     含测试实例）每实例的 DGI 序列导出为 hex，交给 GPPro `--personalize <AID> --store-data <hex>`。
   - `sim-emrtd-perso`：`EmrtdPersoExporter -script=$(EMRTD_PERSO_SCRIPT)`。
   - `sim-both-perso`：EMV 用 `$(SIM_BOTH_EMV_PERSO_SCRIPT)`（默认 `perso/emv/sample.perso`，
     生产集 + DDA），eMRTD 用
     `EmrtdPersoExporter -script=$(EMRTD_PERSO_SCRIPT)`（DG1/DG2/DG15/SOD + K_seed + AA 私钥 +
     CA/PACE 密钥 + LDS2 EF）。

GPPro 与模拟器：`gp --ng --simulator localhost:<port>` 经 `apdu4j` 的 JCSDK socket 直连
jcsl（`GPTool.main` 检测到 `--ng`/`GP_NG=true` 后委托 `pro.javacard.gp.ng.GPToolNG`），无需
Oracle `socketprovider`。NG 被上游标注为**实验性**（`nextgen/README.md`：“experimental work in
progress. **Do not use.**”），故**只用于模拟器**；真卡一律不加 `--ng`（见 §5）。NG 选项/语义
随版本漂移，需含 NG 的 GPPro 构建；本项目验证版本 `globalplatformpro-git
26.06.04.r26.gb976523`（manifest 26.09.01-SNAPSHOT）。

> **2026-12-03 调查**：当前 Arch 包 `globalplatformpro-git
> 26.06.04.r54.g5d8b096-1`（jar manifest `26.11.29-SNAPSHOT`）**不含
> `pro/javacard/gp/ng` 类**：`--ng` 被解析但会回退 classic PC/SC，`--simulator`
> 直接报 `simulator is not a recognized option`。因此**不能**通过删除 `--ng` 修复；
> 删除 `--ng --simulator` 会让 GPPro 走真实 PC/SC 读卡器，存在误写实卡的风险。
> 模拟器部署应换回含 NG 的 GPPro 构建，或使用 Java Card SDK 的 AMService
> （见 `TODO.usim.md` 与 `docs/specs/usim/phase4.md`）。

### 模拟器限制

- 始终报告**接触**接口（`APDU.getProtocol()`）；非接触流只能用 `TEST_CONTACTLESS=1` 验证。
- `APDU.getProtocol()` 不参与角色/CVM/PIN 决策，但实例可选性（PPSE/非接触实例在接触接口
  是否 `6A82`）依据它。
- 安全域**仅支持 SCP03**（FCI 只宣告 SCP03，其他 `INITIALIZE UPDATE P2` 回 `6A86`）；
  SCP02 无法协商。详见 [research-notes.md](research-notes.md) §11。
- 不实现 `ALG_DES_MAC*_ISO9797_1_M2_ALG3`（见 [cryptography.md](cryptography.md) §4）。
- 每次 `make sim*`/`make test*` 都会重启模拟器，卡被清空，需重新部署与个性化。

## 5. 真卡安装

`make card-both-install` / `make card-emv-install` / `make card-emrtd-install` 用 GPPro 对 PC/SC
读卡器中的卡：**只 LOAD**（不自动 install，保证实例 AID 与部署计划一致），再按部署计划逐条
创建实例。`card-both-install`（both）加载 common+emv+emrtd 并按 `deploy.conf` 创建生产实例（不含
测试实例）；`card-emv-install` 加载 common+emv 并按 `deploy-emv.conf`（生产）+
`deploy-emv-test.conf`（测试）创建；`card-emrtd-install` 加载 common+emrtd 并按
`deploy-emrtd.conf` 创建 LDS1/LDS2 实例。与模拟器共用同一 GPPro 二进制和
`--load`/`--create`/`--personalize` 命令集，区别仅在传输（此处 classic PC/SC，不加 `--ng`）与
安全通道（真卡 SCP02/SCP03 自动协商）。CAP_MODE 同 §4。

```
make card-both-install                     # both：加载三 CAP + 生产实例（deploy.conf）
make card-emv-install                      # EMV：common+emv + 生产/测试实例
make card-emrtd-install                    # eMRTD：common+emrtd + LDS1/LDS2
make card-uninstall                        # 删除全部实例 + emv/emrtd package（重装前清卡）
make card-emv-install GP_ARGS="--key-enc ... --key-mac ... --key-dek ..."
make card-emv-install GP_PERSONALIZE=1     # 追加 INSTALL [for personalization]
make card-both-perso / card-emv-perso / card-emrtd-perso   # 下发每实例 DGI 序列（见下）
```

> Java Card 不自动回收已删除对象；反复失败的 INSTALL 会在持久堆留下泄漏，之后某一实例的
> INSTALL 以 `6F00` 失败。真卡重装前先 `make card-uninstall`（用 `GP_ARGS` 的 SD 密钥删除
> 实例与 emv/emrtd package），或换用新卡。

个性化：`make card-emv-perso` 把 `$(CARD_EMV_PERSO_SCRIPT)`（默认
`perso/emv/sample.perso`，仅生产实例，含 DDA/CDA）每实例的 DGI 序列（由 `PersoExporter` 输出为 hex，即 `PersoScript.sequence()`）交给 GPPro
`--personalize <AID> --store-data <DGI序列hex>`。`--store-data` 基值 `P1=0x01`
（bit0=1）、末块 `|0x80`、`P2` 为块序号，按 SD block size 自动分块，与 applet 的
`P1.b8` 完成信号一致；`--store-dgi-file` 的明文分支 `P1.bit0=0` 时 applet 返回 0 长度
报告（不回数据），同样可用。需手工控制 `P1` 时用 `--store-data-raw <APDU>`（`P2` 仍由
GPPro 管理）。applet 经 `Personalization.processData` 处理 DGI，与 SCP 无关，因此
SCP02 卡（J3R180 等）同样可用。

真卡实测（J3R180）：读卡器中的 J3R180 报告 **GP 2.3**、**SCP02**（i=15/35/55/75）、
DES3 keyset **version 0**；`config/local.mk` 里的非出厂 tk 直接建链，无需 `--key-ver`。默认
`GPAPI_VERSION=1.6` 构建的 CAP（import `org.globalplatform` 1.6）converter 0 错 0 警、
`--load` 成功（该卡未启用强制 DAP，ISD 无 `MandatedDAPVerification`）。真卡 `--create` 同样
须显式 `--package <PACKAGE_AID_HEX>`（见 §4）。两点已知现象：① `APPLET_AID`（`43415244420101`）
与生产实例 `...01` 的 AID 相同，classic `--create ...02` 会误报
`WARNING: Applet 43415244420101 already present on card`，但实例照常创建，属良性；② 个性化
脚本分生产集 `perso/emv/sample.perso`（`CARD_EMV_PERSO_SCRIPT` 默认）与含测试实例的
`perso/emv/sample-test.perso`（`SIM_EMV_PERSO_SCRIPT` 默认）。真卡只装生产实例
（`DEPLOY_EMV_TEST_CONF=`）时用 `sample.perso`；个性化测试实例用
`make card-emv-perso CARD_EMV_PERSO_SCRIPT=perso/emv/sample-test.perso`。

**J3R180 的 DDA/CDA**：早先 `sample.perso` 个性化回 `6A80` 并非卡不支持
`Signature.ALG_RSA_SHA_ISO9796_MR`，而是在 GP 安全域 `Personalization.processData` 事务内
`Signature.getInstance()` 分配对象失败（探针 2026-11-05 确认原生 MR 可用）。现由
`DdaCrypto`/`PinCrypto` 在安装期创建 crypto 对象，J3R180 可直接用含 DDA/CDA 的
`perso/emv/sample.perso`：

```
make CARD_TARGET=j3r180 card-emv-install
make CARD_TARGET=j3r180 card-emv-perso     # 默认 sample.perso（含 DDA/CDA）
```

真卡**测试实例**（`04`/`06`/`08`）用 `perso/emv/sample-test.perso`（生产 01/02/PSE/PPSE +
`04` + `06` + `08`）；部署全部 7 实例后可跑 `BoundaryTest`/`VelocityTest`/`AesFlowTest`
（`CARD_PORTABLE_SUITES` 的接触部分）：

```
make CARD_TARGET=j3r180 card-emv-install
make CARD_TARGET=j3r180 card-emv-perso CARD_EMV_PERSO_SCRIPT=perso/emv/sample-test.perso
make CARD_TARGET=j3r180 test-emv-card S=BoundaryTest CARD_HOST=pcsc:1
```

两个脚本（`sample.perso`/`sample-test.perso`）的实例 01/02 均带 IAC-Online/Default
（`40 00 00 80 00`，SDA 失败/floor 联机、不对信息性 SDA-selected 置位），并均包含 DDA/CDA。

GP 版本映射：真卡 GP 2.3 → `org.globalplatform` 1.6（与本项目 CAP 的 import 一致）；
GP 2.2.1 → 1.5，需 `GPAPI_VERSION=1.5` 构建（`tools/GlobalPlatform_Card_API-.../1.5/`
已存在）。`make card-emv-install` 只 LOAD/CREATE（`GP_PERSONALIZE=1` 补发
`INSTALL [for personalization]`），不下发 DGI。

eMRTD 真卡：`card-emrtd-install` 创建的 LDS1 实例带 GP `CardReset` 权限（Default Selected），
以便读卡器在选应用前于 MF 读 EF.CardAccess（PACE）。J3R180 上 LDS1/LDS2 安装、个性化与读取
（接触/非接触）均走通。

## 6. 测试体系

- **集成测试**（package `card42.test`）：
  - EMV `test/emv/integration/`：卡命令流 suite 在 `test/emv/integration/card/`
    （`EmvFlowTest`、`DirectoryTest`、`BoundaryTest`、`LogTest`、`VelocityTest`、`AesFlowTest`、
    `OnlineClosedLoopTest`、`IssuerScriptTest` 与 `CardBlockTest`，后者由 `test-emv-sim` 的
    第二阶段（重启模拟器、重新部署/个性化）在第二个模拟器生命周期执行）；主机内核 suite 在
    `test/emv/integration/host/kernel/{contact,contactless}/`（`ContactKernelTest`、
    `ContactlessTest`）；CLI suite 在 `test/emv/integration/host/cli/`（`TerminalCliTest`）；
    测试替身与助手（`Checks`/`TestTerminals`）在
    `test/common/integration/support/`（EMV 与 eMRTD 集成套件共用）。
  - eMRTD `test/emrtd/integration/`：`EmrtdBacTest`（SELECT + AA + BAC + SM 读 DG1/DG2/COM/DG15/SOD
    + PA）、`EmrtdLds2IntegrationTest`（LDS2 Travel 记录 + CardAccess）、
    `EmrtdLds2AppsIntegrationTest`（LDS2 Visa/Additional Biometrics）、
    `EmrtdLds2WriteIntegrationTest`（结构化签名 + APPEND + 验签）、
    `EmrtdLds2OpsIntegrationTest`（FMM / SEARCH / READ all / UPDATE+ACTIVATE / Exit/Visa/Cert 写入）、
    `EmrtdLds2AlgorithmsIntegrationTest`（LDS2 PACE/CA AES-128、PACE-CAN、TA RSA-PSS）、
    `EmrtdLds2CliIntegrationTest`（`lds2` PACE→CA→TA + 多记录 EF + `-append`）、
    `EmrtdPaceIntegrationTest`（PACE 3DES/AES-128）、`EmrtdChipAuthIntegrationTest`
    （Chip Authentication ECDH）。
  - suite 与介质无关：`-host=socket:...` 打模拟器（`make test-emv-sim` / `test-emv-sim-run` /
    `test-emrtd-sim` / `test-both-sim`），`-host=pcsc` 打 PC/SC 真卡（`make test-emv-card S=<Suite>`）；
    eMRTD 真卡用 `make test-emrtd-card`（全部 `EMRTD_SUITES`）或
    `make test-emrtd-card-run S=<Suite>`，读卡器序号用 `CARD_HOST=pcsc:<idx>`（如 ACR1581 的
    PICC 口是 `pcsc:1`；默认 0 是 SAM 槽）。
    真卡并非全部 suite 可移植：`LogTest` 依赖测试实例 `06`；`ContactlessTest` 需非接触读卡器
    且断言 AIP `0x6900`/DDA/CDA（对 SDA-only 卡不可移植）；`IssuerScriptTest` 与 `CardBlockTest`
    会 block 整卡（不可逆），故 `CARD_PORTABLE_SUITES` 不含两者。
- **纯 JVM 单测**（package `card42.test`）：`make test-unit` 无需模拟器；
  `make test-unit-common|-emv|-emrtd` 可按模块运行（模块模式仍先跑公共守卫）。
  - 公共入口与套件在 `test/common/unit/`：`UnitTests` 为调度器，`CommonSuites` 列公共/守卫套件；
    `support/{Asserts,NvmProbe,NvmReport}`；host/common 原语在
    `host/{codec,util,transport}`，card/common 原语在 `card/{tlv,crypto}`；
    `LayeringTest`/`TestLayoutTest`/`AllocationCensusTest`/`NvmBaselineTest` 是跨模块守卫/基线。
  - EMV 卡内类（`Tlv`/`TlvReader`/`DolReader`/`Dgi`/`DgiReader`/`TlvTags`/`EMVCommands`/
    `EMVStatus`/`EMVRoles`/`EMVCodes`/
    `EMVProtocolState`/`EMVStaticData`/`Defaults`/`PaymentData`/`FciBuilder`/`RecordBuilder`/
    `DirectoryBuilder`/`SdaCertificateData`/`CardRiskManagement`/`Iad`/`RecordStore`/
    `TransactionLog`/`OfflineRisk`/`CryptoProfile`/`SessionKey`/`SecureMessaging`/
    `PersoErrors`/`PersoRules`）链接 `test/common/stubs` 的极小
    `Util`/`ISOException`/`JCSystem`/`CryptoException` 桩，套件在
    `test/emv/unit/card/{tlv,data,state,risk,perso,crypto}`，列表在 `EmvSuites`。
  - eMRTD 卡内类（`Tlv`/`BacCrypto`/`MrzKeySeed`/`SecureMessaging`/
    `AbstractSecureMessaging`/`Iso7816Sm`/`Iso7816SmAes`/`Pace`/
    `ChipAuth`/`LdsFileSystem`/`Lds2FileSystem`/`LdsCatalog`/`AaCrypto`/`EmrtdTags`）链接
    `test/common/stubs`（含 JCE 背书的 `MessageDigest`/`Signature`/`RandomData`/`KeyAgreement`/
    RSA 密钥桩），套件在 `test/emrtd/unit/card/`，host 套件在 `test/emrtd/unit/host/`，
    列表在 `EmrtdSuites`。
  - EMV host 组件覆盖 `PersoScript`/`Sda`/`TagPolicy`/`AcCrypto`/`SmCrypto`/`ClearingHost`
    与终端内核数据/算法，套件在
    `test/emv/unit/host/{codec,crypto,perso,clearing,cli,oda,transport,kernel}`。
  - `test/common/unit` 只进单元构建（`UNIT_SRC`），不参与 `make host`/集成构建；
    集成共享的 `Checks`/`TestTerminals` 在 `test/common/integration/support/`，
    由 `TEST_COMMON_SRC` 编入 `HOST_TEST_SOURCES`。
- **参考主机栈 package `card42.host.<module>`**：`host/common/{util,codec,crypto,transport,report,cli}`
  为内核与各模块**共用**的原语；`host/emv/kernel/{core,data,entry,oda,analysis,cvm,script}`
  （package `card42.host.emv.kernel.<submodule>`）为终端内核；`host/emv/report`、
  `host/emv/app/{issuer,perso}`、`host/emv/cli`（入口 `Main`，命令适配器在
  `host/emv/cli/command`）；`host/emrtd/{transport,lds,access,pa,aa,perso,report,cli}` 为
  eMRTD 栈。依赖方向由 `LayeringTest` 守卫（`common` 无依赖；`emv.*` 内部分层；
  `emrtd → common`）。`host/` 只含产品栈：库层不依赖测试设施或测试数据——进度/诊断经
  `Reporter` 输出，ODA 验证返回结果对象并接受显式 `CaKeyStore`/`SdaKeys`，SDA 生成器从
  `-keys=<path>` 的 `SdaKeyProfile` 取密钥，发卡行主机 `IssuerHost` 由 CLI 与测试共用（无内置
  密钥）；测试替身（`ClearingHost`）、示例密钥（`TestKeys`）与测试助手分别在
  `test/emv/unit/host/clearing` 与 `test/common/fixtures`。测试依赖 `card42.host`，反向无依赖。
  `-host=socket:...` 经 `COMService` 的 `SocketCardTerminalProvider` 打模拟器；该 provider 由
  `card42.host.common.transport.Terminals` 在运行时按名解析，主机栈无编译期依赖。provider
  可位于 module path 或 classpath（`Terminals` 在未注册时反射加载并 `Security.addProvider`）。
  **JDK 21 注意**：`-p COMService --add-modules ALL-MODULE-PATH` 会遮蔽 `jdk.crypto.ec`，使
  `SHA256withECDSA` 不可用，影响 eMRTD PA/LDS2 验签；集成测试 runner 已改用
  `-cp <classes>:<COMService>/socketprovider.jar`，CLI 建议同样用 classpath。
- **条件跳过与覆盖边界**：下列 suite 只在各自门控构建/介质下执行，不在默认矩阵内，故其规范
  覆盖仅存在于对应矩阵；引用这些行为时以门控矩阵为准：
  - `ContactlessTest`（及 `TerminalCliTest` 的 contactless 路径）仅在 `TEST_CONTACTLESS=1`
    构建下执行，默认构建整体跳过（`docs/specs/common/architecture.md` §7）。
  - `CardBlockTest` 由 `test-emv-sim` 在第二个模拟器生命周期（重启后重新部署/个性化）执行，
    不在 `EMV_SUITES`；`IssuerScriptTest`（`EMV_SUITES` 末项）与 `CardBlockTest` 均会 block 整卡，
    故都不在 `CARD_PORTABLE_SUITES`，真卡按约束不跑。
  - `LogTest` 依赖 jcsl「SELECT 失败后仍选中」，不在 `CARD_PORTABLE_SUITES`，真卡不可移植。
  - `EmvFlowTest` 按 AIP/实例与个性化状态跳过接触less/通用断言；`LayeringTest` 非仓库根运行时跳过。
  - `test-emv-card` 仅接受 `CARD_PORTABLE_SUITES`（`mk/test.mk`），其余套件提示改用
    `test-emv-sim-run`，避免误跑不可移植套件。
  - 尚无端到端覆盖的规范区域（eMRTD 卡侧命令级、主机 CLI 流程、非接触 Entry Point/内核
    Restart/冲正等）登记在 `TODO.emv.md`/`TODO.emrtd.md`。

`make test-both-sim` 的验收：`make`/`make verify` 0 错 0 警告；`make test-unit`、`make test-both-sim`、
`make TEST_CONTACTLESS=1 test-both-sim`、`make test-emrtd-sim` 全绿。

## 7. 命令速查

```bash
make                       # debug + release CAP 两套 + 五个主机 jar
make card / card-common / card-emv / card-emrtd / card-usim
make host / host-common / host-emv / host-emrtd / host-emv-cli / host-emrtd-cli
make verify                # 校验全部（release + debug）export
make CAP_MODE=release ...  # 用 release CAP 部署/测试（默认 debug）
make TEST_CONTACTLESS=1    # 测试构建
make sim-emv-install / sim-emrtd-install / sim-both-install   # 启动 + 安装（加载 CAP + 建实例）
make sim-usim-install / test-usim-sim                        # USIM 阶段 0（无个性化）
make sim-emv-perso / sim-emrtd-perso / sim-both-perso         # 个性化
make test-emv-sim              # EMV：部署 + 个性化 + 全部 suite（含 CardBlockTest 重启阶段）
make test-emv-sim-run S=AesFlowTest # 起模拟器并只跑一个 EMV suite
make test-emrtd-sim            # eMRTD：部署 + 个性化 + 全部 suite
make test-emrtd-sim-run S=EmrtdBacTest   # 只跑一个 eMRTD suite
make test-both-sim             # both 共存矩阵
make test-emv-card / test-emrtd-card / test-both-card   # 真卡矩阵
make test-emv-card S=EmvFlowTest    # 对真卡（PC/SC）跑一个 EMV suite
make test-emrtd-card           # 对真卡（PC/SC）跑全部 eMRTD suite
make test-emrtd-card CARD_HOST=pcsc:1         # 指定读卡器序号（PICC=1）
make test-emrtd-card-run S=EmrtdBacTest       # 对真卡只跑一个 eMRTD suite
make sim-stop              # 停止模拟器
make card-both-install         # 真卡安装 both（common+emv+emrtd，deploy.conf 生产实例）
make card-emv-install          # 真卡安装 EMV（含 04/06/08 测试实例）
make card-emrtd-install        # 真卡安装 eMRTD（common+emrtd）
make card-usim-install         # 真卡安装 USIM 阶段 0（写卡前须单独确认，不清旧应用）
make card-usim-install USIM_LOAD_COMMON=0  # 复用真卡已有 card42.common，仅 LOAD USIM CAP
make card-uninstall            # 真卡清卡（删除全部实例 + emv/emrtd package）
make card-both-perso           # 真卡个性化 both（EMV 生产集 + eMRTD 样例）
make CARD_TARGET=j3r180 card-emv-perso   # J3R180：默认 sample.perso（含 DDA/CDA）
make card-emrtd-perso          # 真卡个性化 eMRTD（默认 perso/emrtd/sample-sha256.perso）
make card-emv-perso CARD_EMV_PERSO_SCRIPT=perso/emv/sample-test.perso  # 真卡含测试实例
make CARD_TARGET=j3r180 card-emv-perso CARD_EMV_PERSO_SCRIPT=perso/emv/sample-test.perso  # 测试集（04/06/08）
make clean                 # 清理 build/
```

### 7.1 主机 CLI

两个可执行 jar：`card42-emv-cli.jar`（`card42.host.emv.cli.Main`）与
`card42-emrtd-cli.jar`（`card42.host.emrtd.cli.Main`），用
`java -jar build/deliverables/card42-emv-cli.jar <command> <subcommand>` 运行。命令为子命令式：

```
# card42-emv
perso    export [-script=<path>] [-keys=<path>]   个性化脚本 → GPPro hex
terminal pay     [options]                        接触/非接触跑一笔完整交易
terminal entrypoint [options]                     Entry Point 诊断
terminal inspect [options]                        只读侦察（目录/FCI/记录/ODA）
terminal apdu    [options]                        发送原始命令 APDU（-apdu/-file/stdin）
issuer   authorize|arpc|script|keys               发卡行主机：ARPC/CSU、71/72 脚本、会话密钥
card     block-app|unblock-app|block|pin-change|pin-unblock|get-data|atc|last-online-atc
version / help [command]

# card42-emrtd
terminal emrtd read    -host=... -doc=... -dob=YYMMDD -doe=YYMMDD [-pace] [-can=<6 digits>] [-ca] \
                       [-ta -ta-chain=<file> -ta-key=<hex>] [-csca=<cert>] [-json[=1]]  BAC/PACE+SM+CA+TA+PA+AA
terminal emrtd inspect -host=... -wait=<s> -trace [-json[=1]]                                    只读（COM/DG15）
terminal emrtd lds2    -host=... -wait=<s> -trace [-app=travel|visa|biometrics] \
                       (-pace -doc=... -dob=YYMMDD -doe=YYMMDD | -can=<CAN>) \
                       [-ca] [-ta -ta-chain=<file> -ta-key=<hex>] \
                       [-record=entry|exit|visa|cert|all] [-json[=1]] \
                       [-append=<json> -ts-key=<pem> [-cert-ref=n] -yes]  LDS2 CardAccess/记录/追加
terminal emrtd ta-export -dir=<path>                                          生成 demo CV 证书链 + 终端私钥
terminal emrtd apdu    -host=... -wait=<s> -trace -apdu=<hex>                                  原始 APDU
version / help
```

`terminal apdu` 从 `-apdu=<hex>`（可重复）、`-file=<path>`（每行一条，`#` 注释）或 stdin
读取命令 APDU，逐条打印 `> C-APDU` / `< R-APDU SW=xxxx`，用于验证卡侧边界与负例。

`issuer` 族是 `-issuer-cmd` 桥接的另一端：`issuer authorize` 读 stdin 的一行 JSON 请求
（`arqc/atc/tvr/aid`）并输出一行 JSON 授权（`arc/auth/scripts`）；`issuer arpc` 计算 ARPC
Method 1/2；`issuer script` 构建（并可用 Format 1 SM 保护）71/72 模板；`issuer keys` 打印
KCV 与 A1.3 会话密钥。例如：

```bash
java -p tools/java_card_devkit_simulator-linux-bin-*/client/COMService \
     --add-modules ALL-MODULE-PATH -jar build/deliverables/card42-emv-cli.jar \
     terminal pay -iface=contact -host=socket:localhost:9025 \
     -ca-keys=perso/emv/sample.ca.keys -floor=0 -tac-online=0000008000 \
     -issuer-cmd="java -jar build/deliverables/card42-emv-cli.jar issuer authorize \
       -icc-key=343864C2E085AB3E433D2F982945E61F"
```

`card` 族把卡侧后发行命令与 GET DATA 暴露给运维/调试：`block-app`/`unblock-app`/`block`
与 `pin-change`/`pin-unblock` 走 Format 1 安全报文（`-mac-key=`，PIN 改密另需 `-enc-key=`），
`get-data`/`atc`/`last-online-atc` 为普通 GET DATA。`card block`、`pin-change`、`pin-unblock` 均改变卡状态，需 `-yes` 确认。
退出码：`0` 成功（SW=9000）、`1` 卡拒绝（非 9000）、`2` 用法或连接错误。

`terminal pay` 的传输描述符支持 `pcsc[:<idx>]`（真卡）与 `socket:<host>:<port>`（模拟器）。
打模拟器时把模拟器的 socket provider 放到 classpath（或 module path；见上节 JDK 21 注意）：

```bash
java -cp build/deliverables/card42-emv-cli.jar:build/deliverables/card42-emv.jar:build/deliverables/card42-common.jar:tools/java_card_devkit_simulator-linux-bin-*/client/COMService/socketprovider.jar \
     card42.host.emv.cli.Main terminal pay -iface=contact -host=socket:localhost:9025 \
     -ca-keys=perso/emv/sample.ca.keys -pin=1234 -floor=none
```

`terminal pay` 退出码：`0` 批准（TC）、`1` 拒绝（AAC）、`2` 用法或连接错误。`-json` 把结构化
报告写 stdout，诊断写 stderr；`-report=<path>` 写文件。`-trace` 打印每个 APDU。在线授权支持
闭环（`-icc-key=`/`-csu=`/`-arc=`）、外部子进程一行 JSON（`-issuer-cmd=`）与静态回放
（`-auth=`）；`-online=auto|always|never|decline` 覆盖策略。详细选项见
`java -jar build/deliverables/card42-emv-cli.jar help "terminal pay"`。

## 8. 备注

- 源码 UTF-8，applet 用 `-encoding UTF-8` 编译。
- 默认 converter 目标 Java Card `3.0.5`；仅用 classic API，其他目标（如 `3.1.0`）在
  `JC_API_VERSION` 匹配时可用。
- 模拟器卡内 `org.globalplatform` 包版本为 **1.6**；构建用
  `tools/GlobalPlatform_Card_API-org.globalplatform-v1.7.1/1.6/` 的 API jar + `exports23`
  同时供 `javac` 与 converter `-exportpath`，CAP 原生 import 1.6，无需后处理。
- **库 CAP 稳定性**：common 冻结；API 变更须升 `COMMON_VERSION` 并重建依赖 CAP；重建时可把
  上一版 `common.exp` 放入 exportpath 并用 `-exportmap` 钉 token。
- 依赖 CAP 的 `Import.cap` 记录 `card42.common` 的 package AID（`43 41 52 44 42 00`），
  jcsl 先 LOAD common 再 LOAD 业务 CAP。
