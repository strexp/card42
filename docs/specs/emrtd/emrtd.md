# eMRTD (ICAO 9303) — card42-emrtd

> eMRTD 实现的当前设计：LDS1 + BAC + ISO/IEC 7816-4 安全报文 + Passive Authentication +
> Active Authentication（RSA ISO 9796-2 SHA-1/SHA-256，或 ECDSA P-256/SHA-256、P-384/SHA-384，
> 随样例变体），以及
> LDS2 应用、EF.CardAccess/SecurityInfo 解析、Chip
> Authentication（ECDH，3DES / AES-128）、PACE（ECDH 通用映射，3DES 与 AES-128 宣告，MRZ 与 CAN）与
> **Terminal Authentication（v1，ECDSA P-256/SHA-256 / RSA-PSS-SHA-256；含 EF.CVCA 与 PACE 下发
> CAR）**。EAC 1.11 的附加生物识别加密属 ICAO 范围外（Doc 9303-11 §7.2 未定义算法/密钥，
> 见 [`algorithm-support.md`](algorithm-support.md) §5），不作为缺口
> （[`TODO.emrtd.md`](../../../TODO.emrtd.md)）。TA 的决策与协议见
> [terminal-authentication.md](terminal-authentication.md)。

## 1. 范围与 AID

| 角色 | 实例 AID | Class AID |
|------|----------|-----------|
| LDS1（issuer stored data） | `A0 00 00 02 47 10 01`（ICAO DF name） | `43 41 52 44 42 02 01`（`card42.emrtd.EmrtdApplet`） |
| LDS2 Travel Records | `A0 00 00 02 47 20 01` | 同上 |
| LDS2 Visa Records | `A0 00 00 02 47 20 02` | 同上 |
| LDS2 Additional Biometrics | `A0 00 00 02 47 20 03` | 同上 |

applet 位于 `card42.emrtd` package / `card42-emrtd` CAP，依赖库 CAP `card42common`
（`card42.common`）。实例 AID 是标准 ICAO DF name（别名：其 RID 与 package RID 不同，
对 INSTALL 时选择的**实例** AID 是允许的）。

## 2. LDS1 文件系统

LDS1 应用是一组以 2 字节 FID 寻址的透明基本文件（ICAO Doc 9303-10 §4.6）：

| 文件 | FID | 容量 |
|------|-----|------|
| DG1–DG16 | `0101`–`0110` | 无固定预算，按 DGI 声明长度增长 |
| EF.CardAccess | `011C` | 同上 |
| EF.SOD | `011D` | 同上 |
| EF.COM | `011E` | 同上 |

所有 EF 的上限只有协议上限 **32767**（15 位 READ BINARY 偏移 / DGI 长度字段，
`EmrtdTags.MAX_EF_BYTES`）；不存在按文件写死的预算。

EF.CardSecurity 也是主文件 EF（`011D`，Doc 9303-10 §3.11.4），与 DF 内的 EF.SOD 同 FID：
LDS1 实例在 `SELECT MF` 后用 `SELECT FILE 011D` 选主文件 EF.CardSecurity（`LdsMfStore`），
普通 `SELECT 011D` 仍指向本 DF 的 EF.SOD；读访问为 PACE（Table 34）。它由 DGI `FF05`
个性化（§8），与 LDS2 应用共享同一主文件文件（每张卡一个 EF.CardSecurity）。
EF.CardSecurity 的个性化预算为 4096（`LdsMfStore.CARD_SECURITY_CAPACITY`）；EF.SOD 与
EF.CardSecurity 都内嵌 Document Signer 证书链，实际 DSC 证书可达 ~2 KB，容量是受限卡持久
内存的**上限**（`LdsFile`/`Lds2TransparentFile` 按需分页），故取足够余量而不预先占用。

`SELECT FILE`（P1=02，P2=0C）按 FID 选 EF；`READ BINARY`（`B0`）读窗口。READ BINARY 接受
ISO/IEC 7816-4 §6.1.1 的两种寻址形式：P1 b8=0 时 P1P2 为所选 EF 的 15 位偏移
（Doc 9303-10 §3.6.3.1 Table 4）；P1 b8=1 时 P1 的 b5..b1 为短 EF 标识、P2 为 8 位偏移，
无需 SELECT（Doc 9303-10 §3.6.3.2 Table 5）。合法 SFI 同时把该 EF 设为当前 EF
（ISO/IEC 7816-4 §6.1.2），故大 EF 在 SFI 前缀读取后可直接按偏移续读、无需再 SELECT——
这正是读卡器读取大于 256 B 的 EF 的方式。SFI 形式对 eMRTD 是**强制**的；SFI 为 FID 的低
5 位。FID 或 SFI 缺失回 `6A82`；无当前 EF 的偏移读取回 `6986`。每个 EF 没有按文件写死的
容量：它在个性化时按 DGI 声明长度增长、上限为 32767（见 §8）；后备存储是 **256 B 分页**
（`LdsFile`，页在首次写入时按需分配、跨写复用），所以未用或很小的 EF 几乎不占空间，而一个
多 KB 的 DG2 只花它实际写入的字节，不需要一整块连续 EEPROM，也不会在增大时复制旧内容
（J3R180 内存预算见 [../common/research-notes.md](../common/research-notes.md) §14）。

EF.CardAccess（`011C`，与 EAC 的 EF.CVCA 同 FID）作为透明 EF 提供，使 LDS1 实例宣告 PACE
（Doc 9303-10 §3.11.3）。该文件属于主文件，故 applet 也服务 SELECT FILE 的 MF 形式
（无数据 `P1=00`，或带 FID `3F00` 的 `P1=00/02`）：读卡器可在选择 eMRTD 应用**之前**
（SELECT MF、SELECT `011C`、READ BINARY）或之后于 MF 层读 EF.CardAccess。MF 预读要求
LDS1 实例在复位后被 Default Selected；这是 GP `CardReset` 权限（create 时 `--privs CardReset`；
GPPro 已退役的 `--default` 旗标对 `--create` 不编码，而 `--make-default` 在 J3R180 上回
`6A80`）。真卡与模拟器安装目标（`card-emrtd-install` / `card-install`、
`sim-emrtd-install` / `sim-install`）都以该权限安装 LDS1 AID；jcsl 同样遵守。

EF.COM 由卡侧根据数据组索引（E1.6）按规范形式
`60 { 5F01 LDS version (4 bytes), 5F36 Unicode version (6 bytes), 5C tag list }`
生成（Doc 9303-10 §4.6.1 Table 35）；EF.COM 内没有 `5F37`。

applet 实现 `javacardx.apdu.ExtendedLength`，故扩展长度 APDU 能到达 applet（符合规范的
读卡器做 RSA-2048 Active Authentication 时需要）。`processCommand` 用
`getIncomingLength`/`receiveBytes` 把命令数据装配进瞬态 `EmrtdScratch.raw`（超过 JCRE 缓冲的
扩展长度命令，其 SM 封装 >255 B），并把 4 字节头保留在偏移 0 供 SM 解包。

## 3. 命令

| INS | 命令 | 说明 |
|-----|------|------|
| `A4` | SELECT (by name / SELECT FILE) | SELECT by name 回 `6F 09 84 07 <DF name>`（明文由 JCRE 匹配；SM 内到达时由 applet `selectByName` 匹配，见下） |
| `B0` | READ BINARY | 所选 EF 偏移（P1 b8=0）或短 EF 标识（P1 b8=1，P2 偏移）；不用 `READ BINARY2`（`B1`） |
| `84` | GET CHALLENGE | 8 字节 RND.ICC |
| `82` | EXTERNAL AUTHENTICATE | BAC 互认证（40 字节数据） |
| `88` | INTERNAL AUTHENTICATE | Active Authentication（8 字节挑战） |
| `22` | MSE | Chip Authentication `MSE:SET KAT`（§13）、PACE `MSE:Set AT`（§16） |
| `86` | GENERAL AUTHENTICATE | AES Chip Authentication 变体、PACE 四步（§16） |

LDS2 应用另加 `B2`/`E2`/`A2`/`5F`/`D7`/`44`（§11）。`EmrtdApplet` 按角色分派：LDS1 服务
上表，LDS2 角色服务 LDS2 记录/透明命令以及公共安全命令。

`AppletBase.rejectUnmatchedSelect()` 覆写为 `false`，使 `INS=A4` 进入命令分派器（eMRTD 用
A4 作 SELECT FILE，不同于 EMV 中非选中的 A4 表示「SELECT by name 未匹配」）。

**SM 内的 SELECT by name**：标准读卡器先做 PACE、再以 SM 包裹 `SELECT <DF name>` 选择应用
（JMRTD `sendSelectApplet(true)`）。SM 数据域是加密信封，JCRE 无法按 AID 匹配，命令会落到
applet 分派器；`EmrtdApplet.selectByName()` 在解包后按本实例 DF name 匹配：匹配则回 FCI
（`6F 09 84 07 <DF name>`）并**保持已建立的 SM 会话**，不匹配回 `6A82`。LDS1 与 LDS2 角色
共用同一逻辑。

## 4. Basic Access Control (Doc 9303-11 §4.3)

- **K_seed** = SHA-1(MRZ_information) 的前 16 字节，MRZ_information = 证件号（9 位，`'<'`
  补齐）+ 校验位 + 出生日期 + 校验位 + 有效期 + 校验位。校验位 = 7-3-1 加权和
  （Doc 9303-3 §4.9）。
- **K_enc / K_mac** = SHA-1(K_seed ‖ `00 00 00 01` / `…02`) 的前 16 字节，奇 DES 奇偶校验。
- **互认证**：GET CHALLENGE（RND.ICC）→ 终端发 `E_IFD ‖ M_IFD`，其中
  `S = RND.IFD ‖ RND.ICC ‖ K_IFD`、`E_IFD = 3DES-CBC(K_enc, S)`（零 IV）、
  `M_IFD = MAC(K_mac, E_IFD)`；卡校验 M_IFD 与 RND.ICC 后回由新的 `K_IC` 构造的
  `E_IC ‖ M_IC`。
- **会话密钥**：先 `Kseed = K_IFD ⊕ K_IC`，再 `Ks_enc = KDF(Kseed, 1)`、`Ks_mac = KDF(Kseed, 2)`
  （Doc 9303-11 §4.3.1 step 5 / §9.7.4、Appendix D.3）；
  **SSC** = RND.ICC 最右 4 字节 ‖ RND.IFD 最右 4 字节。

## 5. 安全报文 (Doc 9303-11 §9.8)

BAC 之后终端置 `CLA | 0x0C` 并封装每条命令：

```
command data = [DO85|DO87] [DO97] DO8E
response data = [DO85|DO87] DO99 DO8E
```

- **DO87**（加密数据，even INS）= `87 <len> 01 <3DES-CBC(Ks_enc, M2-pad(data))>`（零 IV）；
- **DO85**（明文数据，odd INS）= `85 <len> <data>`；even INS 用 DO`87`、odd INS 用 DO`85`
  （Doc 9303-11 §9.8.4）；
- **DO97** = `97 01 <Le>`；
- **DO99** = `99 02 <SW1 SW2>`；
- **DO8E** = `8E 08 <retail MAC>`。

MAC 输入（ISO/IEC 9797-1 algorithm 3，密钥 Ks_mac）：

```
command:  pad(SSC ‖ pad(CLA' INS P1 P2) ‖ [DO87|DO85] ‖ DO97)
response: pad(SSC ‖ [DO87|DO85] ‖ DO99)
```

SSC 是 64 位大端计数器，每次 MAC 前自增。DO87 用 BER 短/长形式长度；会超过 256 字节短
APDU 缓冲的响应由终端分块。单次 `READ BINARY` 及**短 Le** 的 `READ RECORD` 的明文窗口上限由**活动 SM
profile 的块大小**决定（`SecureMessaging.maxResponseData()`，构造期算一次）：3DES（8 B 块）
为 231（`0xE7`，DO87 的 `0x81` 长度 + 232 B M2 填充 + DO99/DO8E 共 250 B）；AES-128（16 B 块）
为 223（`0xDF`，填充后到 224 B，包络 242 B）。232/224 B 明文会分别到 258 B 超限，真卡表现为
`6700`（JMRTD 用 AES PACE 读大 DG 时暴露）。主机 `LdsReader` 的偏移分块读请求
`READ_LE = 256`（短 APDU 最大窗口），由卡按活动 SM profile 截断到 231/223 B；**不得**
以「返回块 < 请求块」判 EOF——AES 下卡会合法地只回 223 B，须读到位移越过 EF 末尾（0 字节 /
`6B00`/`6A82`/`6A86`）才算完整。**不要**用 `0xE7` 这种“具体窗口”值做偏移分块：部分芯片
（实测某中国护照）对指定 Le 大于文件长度回 `6CXX`，随后还会让当前 SM 会话拒绝续读命令，
而 Le=256 会直接返回实际长度并保持会话。短 EF 标识符读取仍用 `CHUNK = 0xE7`。
AES-128 的 PACE SM 用 `Iso7816SmAes`（§16）。

**READ RECORD 的大记录路径（2026-10-22）**：`READ BINARY` 可以用偏移分块，但记录 EF 没有偏移，
而 Doc 9303-10 §3.7.2 Table 11 规定 `READ RECORD` 的 Le 是扩展形式 `00 00 00`（一次返回整个
记录）。因此超过短 APDU 窗口的记录不能沿用上面的 231/223 分块：卡侧在记录长度超过
`maxResponseData()` 时改用 `EmrtdScratch.record`（1 KB）承载明文、`EmrtdScratch.recordEnvelope`
（1 KB）承载 SM 信封，由 `SecureMessaging.wrapLarge()` 以 `record` 兼作加密与 MAC 输入 scratch，
以扩展响应一次返回（最大 900 B 的 EF.Certificates）。两条缓冲**仅在 LDS2 角色**分配，且是持久
数组（eMRTD 瞬态预算已无 2 KB 余量；大记录读是低频路径，代价是相应 EEPROM 写）。短 Le 仍按
旧行为只返回窗口；主机 `LdsReader.RECORD_LE = 65536` 请求完整记录，SM 的 DO'97' 按 1/2 字节
Le 编解码（2 字节 `00 00` 即扩展 65536）。

**MAC 实现**：ISO/IEC 9797-1 Algorithm 3 的 CBC 段优先用平台 MAC 引擎
（`Signature.ALG_DES_MAC8_ISO9797_M2` 处理需 M2 填充的消息，`ALG_DES_MAC8_NOPAD` 处理
已对齐的消息），再做两次单 DES ECB 终变换 `DES_dec(K2)` / `DES_enc(K1)`（与
`tools/passportapplet` 的 JCOP 实现同构）。平台不支持这些 MAC 签名而报
`NO_SUCH_ALGORITHM` 时自动回退到逐块 `Cipher.ALG_DES_ECB_NOPAD` 的手工构造；两条路径源码同一份，
单测用开关同时验证。这样真卡一次调用即可完成整段 CBC-MAC，避免每个 SM 包在字节码里逐块调用
密码机的开销。

**缓冲与密钥**：两个 SM 包装器共享包级 `SmScratch`（512 B，`CLEAR_ON_DESELECT` 瞬态数组，无瞬态余量时
回退持久数组）。加密区与 MAC 输入区复用同一偏移：`wrap` 把密文直接写入调用方输出缓冲，两区不再并存，
故 512 B 即够。`RetailMac`/`AesCmac` 由包级 `MacEngines` 共享，每实例不再各建引擎。
整个 package 一份，因此每个实例不再各占大量持久内存，
也避免多实例各自惰性分配耗尽瞬态预算（[../common/risks.md](../common/risks.md) §2）。3DES 包装器的
K_enc 与 MAC 的 K1/K2 只在会话密钥变化时装载一次（`Iso7816Sm.reset()` / `Iso7816SmAes.reset()`
在应用重选时清零缓存，且未装载时不再重复清零）。

**等待时间**：PACE/Chip Authentication 的 EC 运算、Active Authentication 的 RSA 签名和
BAC 握手这类可能超过非接触块等待时间的命令，在处理前调用 `APDU.waitExtension()` 申请额外时间
（`EmrtdApplet.requestMoreTime`）。`READ BINARY` 刻意不申请：原生 MAC + 瞬态缓冲后单包远低于超时，
无条件 WTX 反而会给每次读增加一次射频往返。

## 6. Active Authentication (Doc 9303-11 §6.1)

DG15 以 RFC 5280 `SubjectPublicKeyInfo` 存放 AA 公钥
（`6F { SEQUENCE { AlgorithmIdentifier(rsaEncryption), BIT STRING } }`，Doc 9303-11 §6.1.5）。
卡用个性化注入的 AA 私钥对消息 `M = RND.IC ‖ RND.IFD` 做 **ISO/IEC 9796-2 Digital
Signature Scheme 1** 签名（消息恢复）：`RND.IC` 由卡生成（可恢复部分 M1），`RND.IFD` 为
8 字节 INTERNAL AUTHENTICATE 挑战；SHA-1 用 trailer 选项 1（`0xBC`），SHA-256 用选项 2
（`0x34CC`），算法由个性化 DGI `FF0A` 选择（`sample-sha1`/`sample-sha256`）。**ECDSA P-256/SHA-256**
（`FF0A=03`，`sample-ecdsa256`，DGI `FF0D` 走 32 字节 EC 私钥标量）和 **ECDSA P-384/SHA-384**
（`FF0A=04`，`sample-ecdsa384`，DGI `FF0D` 走 48 字节标量）均签 **RND.IFD**（无消息恢复），DG15
存 RFC 5480 EC SPKI（namedCurve = secp256r1 / secp384r1），返回 TR-03111 plain `r‖s`
（Doc 9303-11 §6.1.2.3）；主机分别用自包含 P-256/P-384 验签。
终端用 DG15 公钥做消息恢复并校验 `H(M)`（RSA）。256 字节
RSA 签名装不进 SM 封装的短 APDU，故 AA 在明文下执行（DG15 为公钥，可无 BAC 读取）。

## 7. Passive Authentication (Doc 9303-10 §4.6.2, Doc 9303-11 §5.1)

EF.SOD 是外层 `77` 标签内的 CMS SignedData（RFC 5652）（Doc 9303-10 §4.6.2 Table 36）：

- `CmsSignedData` 提取封装的 LDS Security Object（`eContent`）、首个签名者证书、signed
  attributes、摘要/签名 OID 与签名。
- `LdsSecurityObject` 解析 `SEQUENCE { version, hashAlgorithm, dataGroupHashValues }`。
- `DscVerifier` 用受信任的 CSCA 库校验 Document Signer Certificate：X.509 v3、当前有效期、
  issuer 与 CSCA 匹配、CSCA 签名；`PassiveAuthentication` 校验 `messageDigest` signed attribute、
  验证对 signed attributes（重编码为 SET OF）的签名，并把每个读到的 DG 与其哈希比对；
  `verifyDocumentType` 再按 `2.23.136.1.1.6.2` 校验 DSC 的 DocumentType 覆盖 DG1 的证件类型。
- `PassiveAuthentication.verifyCms` 也用于 **EF.CardSecurity**：`read -ca` / `lds2 -ca` 在把
  CardSecurity 的 CA 公钥用于 Chip Authentication 之前，先用 `-csca` 提供的 CSCA 验证其 CMS
  签名（Doc 9303-11 §6.2 / H7.2）。`-csca` 可指向证书文件或目录；目录下的 `.crt/.cer/
  .pem/.der/.crl` 会被加载。若提供了匹配的 CSCA CRL，`CscaKeyStore.checkRevocation` 会校验
  CRL 签名/有效期并检查吊销；未提供 CRL 时只表示“未检查吊销”，不表示已通过。
- DG 的 EF 可能比编码后的 DG 对象大：部分发行方按固定容量分配 EF，尾部字节未初始化（PRC
  护照实测 EF.DG11=208 B、DG11 对象=31 B，EF.DG15=256 B、DG15 对象=165 B）。SOD 覆盖的是 DG
  的 BER-TLV（tag‖length‖value），因此 `LdsFileUtil.encodedDataGroup` 按外层 TLV 截取，
  `PassiveAuthentication.verifyDataGroup` 对截取后的字节计算摘要；EF 尾部字节不参与 PA，
  tag 不符或 TLV 截断按“不匹配”处理。
- 个性化侧的 `SodBuilder`/`CardSecurityBuilder` 同时支持 RSA PKCS#1 v1.5 与 ECDSA-SHA-256
  的 DSC 私钥；CLI 的 `EmrtdPersoExporter.loadPrivateKey` 接受 EC/RSA PKCS#8。

## 8. 个性化

applet 实现 GP `Personalization.processData`。SD 把**每条** STORE DATA 命令（短 APDU，数据域
≤231 B）原样转发，applet **逐块增量应用**：`DgiStream` 解析 DGI 头（`dgi(2) ‖ len(1 | 0xFF len(2))`，
CPS §3.2；头最多 5 B 可跨块）并把值字节直接交给目标（文件/记录/密钥 sink），DGI 值可任意跨块
（上限 32767，受 15 位 READ BINARY 偏移与有符号 short 约束）。DGI 头在值到达前给出长度，
sink 据此一次性把目标 EF 的页表建到最终大小（`LdsFile`/`Lds2TransparentFile.ensureCapacity`），
不再逐页增长、也不会丢弃旧页表。因此**不再有整段重组缓冲**
（此前的 4096 B `persoBuffer` 已移除）：峰值 RAM 只与一条 STORE DATA 命令有关，与照片大小无关；
文件值经分页 EF 落盘（§2），记录值直接写入记录池（`Lds2RecordFile.beginRecord/appendChunk/endRecord`）。
只有小密钥 DGI（AA 私钥 ≤516 B、CA 标量 32 B、PACE 种子 20 B、BAC 种子 16 B）暂存于固定
scratch。`P2=0` 复位序列，末块（`P1.b8=1`）触发完成校验：LDS1 `LdsCatalog.finalizeCatalog()` +
必填 DGI 校验（FF01 与 DG1），LDS2 无 COM 索引。序列中途截断（`DgiStream.finish` 时仍处于值
状态）回 `6700`，由 SD 事务回滚。

DGI 编号即目标 FID；两个项目 DGI 承载 BAC 与 AA 密钥材料：

| DGI | 值 |
|-----|-----|
| `FF01` | BAC K_seed（16 字节） |
| `FF02` | AA 私钥：`modLen(2) ‖ modulus ‖ expLen(2) ‖ exponent` |
| `FF03` | Chip Authentication 静态私钥标量（P-256，32 字节） |
| `FF04` | PACE 密钥种子 SHA-1(MRZ_information)（20 字节，口令引用 `01`；**卡级**，包级 static） |
| `FF05` | LDS1 主文件 EF.CardSecurity CMS SignedData（DGI 专用：DF 的 `011D` 已是 EF.SOD） |
| `FF06` | PACE 口令编码 f(CAN) = 原始 CAN 字符（6 字节，口令引用 `02`；**卡级**，包级 static） |
| `FF0A` | AA 签名算法（1 字节：`01` = ISO 9796-2 + SHA-1，`02` = + SHA-256，`03` = ECDSA P-256/SHA-256，`04` = ECDSA P-384/SHA-384） |
| `FF0B`/`FF0C` | RSA CVCA 信任点（TA，主/次）：`modLen(2)‖modulus‖expLen(2)‖exponent‖refLen(1)‖CAR‖[eff(6)]‖[auth(4)]` |
| `FF0D` | ECDSA AA 私钥标量（P-256 32 字节或 P-384 48 字节） |
| `<FID>` | EF 内容（DG1 `0101`、DG2 `0102`、DG14 `010E`、DG15 `010F`、COM `011E`、SOD `011D`、EF.CardAccess `011C` 等） |

对 LDS2 角色，DGI 编号是透明 EF 的 FID；EF.CardAccess `011C` 与 EF.CardSecurity `011D`
写入主文件存储 `LdsMfStore`（不在 DF 内），`0x7000 | FID` 则向记录 EF（EF.Certificates
`011A`、Entry/Visa `0101`/`0103`、Exit `0102`）追加一条记录。`Lds2Perso` 同样消费
`FF03`，故 LDS2 EF.CardAccess 宣告的 Chip Authentication 实际可用。`FF04`/`FF06` 是
**卡级** PACE 口令编码（`Pace` 内的包级 static，四个 eMRTD 实例共享）：通常只在 LDS1 段
写一次，三个 LDS2 DF 直接继承；LDS2 段若写这两个 DGI，则覆盖全卡值。样例脚本因此只在
LDS1 段携带 `@can`/`@doc/@dob/@doe`。`CardSecurityBuilder` 围绕匹配密钥的 `ChipAuthenticationPublicKeyInfo`
构造 EF.CardSecurity CMS SignedData（`id-SecurityObject` `0.4.0.127.0.7.3.2.1`）。

`EmrtdPersoExporter` 用新的 RSA-2048 AA 密钥和由 DSC 夹具
（`perso/emrtd/{csca,dsc}.crt`、`perso/emrtd/dsc.key`）签名的 EF.SOD 构造 ICAO 样例护照的
DGI 序列。DG1 与 DG15 内联构造；DG2 由 `Dg2Builder` 构造成 CBEFF/ISO 7816-11 包装
（`75 { 7F61 { 7F60 { A1 SBH, 5F2E } } }`），内含一个 ISO/IEC 19794-5 Basic Facial
Image Record。头像来自输入图片（默认 `perso/emrtd/portrait.png`，可用 `-face=<path>` 覆盖），
按 4:5 居中裁切并把最长边缩到 512 px（`Dg2Builder.MAX_SIDE`）后编码为 JPEG（DG2 约 8 KB）；
图片缺失或不可读即报错，host 不再合成占位图。SOD 覆盖 DG1、DG2、DG11、DG12、DG14、DG15 的
SHA-256 哈希（A3）。DG11/DG12 由 `EmrtdPersoExporter.dg11/dg12` 按 Doc 9303-10 §4.7.11/§4.7.12
构造（DG11 姓名/出生地/住址/电话，DG12 签发机关/签发日期/个性化时间/个性化系统序列号）；
DG14 由 `dg14` 按 §4.7.14 构造为 `6E { SecurityInfos }`，复用
`CardSecurityBuilder.securityInfos` 生成的 `SET OF SecurityInfo`——EF.CardAccess 的 SecurityInfos
加芯片静态 CA 公钥，与 EF.CardSecurity 的 eContent 同源。
`LdsScript` 是人类可读输入格式；`perso/emrtd/sample-sha256.perso` 是默认演示集（另有
`sample-sha1.perso`/`sample-ecdsa256.perso`/`sample-ecdsa384.perso`），
`EmrtdPersoExporter -script=<path>` 个性化每个 `@instance` 段（`-emit` 打印内置样例脚本；
无 `-script` 时用内置样例，头像取自 `-face=<path>`，默认 `perso/emrtd/portrait.png`）。
LDS2 指令为 `@lds2 <role>`、`@cardaccess`、`@cardsecurity`、`@record <fid> <hex>`。

## 9. 主机模块

```
host/emrtd/
├── transport/ EmrtdTerminal
├── lds/common/ LdsFileUtil, AlgorithmIds, CmsSignedData, Sod,
│              LdsSecurityObject, CardAccess, CardSecurity,
│              LdsDataGroup, ParseStatus, LdsIssue, LdsParseResult,
│              LdsTlv, LdsText, LdsDate, LdsBytes, MrzCheckDigit,
│              Cbeff, ImageData
├── lds/lds1/  Dg, Dg1, Mrz, Dg2, FaceImage, Dg3, FingerImage,
│              Dg4, IrisImage, Dg5, Dg7, Dg8/Dg9/Dg10,
│              Dg11, Dg12, Dg13, Dg16, PersonToNotify, Dg15, Com
├── lds/lds2/  Lds2File, Lds2Record, TravelRecord/VisaRecord/BiometricsRecord/
│              CertificateRecord + builders, Lds2Signature, Mrv
├── lds/security/ SecurityInfo, PaceInfo, ChipAuthenticationInfo,
│              ChipAuthenticationPublicKeyInfo, ActiveAuthenticationInfo
├── access/    LdsReader, MrzKeySeed, Bac, Iso7816Sm, Iso7816SmAes,
│              SecureMessaging, ChipAuth, Pace
├── access/lds2/ Lds2RecordWriter, Lds2CertificateStore, Lds2Search, Lds2Fmm
├── pa/        CscaKeyStore, DscVerifier, PassiveAuthentication
├── aa/        ActiveAuthentication
├── perso/     SodBuilder, Dg2Builder, BiometricRecordBuilder,
│              CardSecurityBuilder, LdsScript
├── tools/     EmrtdPersoExporter, SampleData, TaChain
├── report/    PassportReport
└── cli/       Main, command/EmrtdCommand
```

字段模型、状态/issue 语义与 DG 支持矩阵见 [`lds-parsers.md`](lds-parsers.md)。

## 10. 验证

- `make test-unit` — 卡侧密码学（ICAO BAC 向量）、主机 DG 解析器、卡↔主机 SM 交叉校验、
  LDS2 文件系统/记录命令、CardAccess/SecurityInfo、DG3–DG16、Chip Authentication ECDH
  往返与 PA 篡改拒绝、PACE KDF（`test/emrtd/unit`）；`EmrtdPersoStreamTest` 另覆盖分页 EF
  （跨页读写、更新 gap、容量/激活拒绝）、DGI 流式帧解析（头/值跨块、空值、截断、超长）与
  LDS1/LDS2 逐块（1–13 B）个性化，含 5000 B DG2。LDS 字段模型测试：
  `LdsCommonTest`（TLV 偏移/截断、编码、日期、校验位、分发器）、`MrzTest`、
  `DgBiometricTest`（DG2/3/4）、`DgTextTest`（DG5/7/8–13/16）、`MrvTest`。
- `make test-emrtd-sim` — 模拟器端到端：SELECT LDS1、AA、BAC、SM 读 DG1/DG2/COM/DG15/SOD、
  PA（DSC 链 + 签名 + DG 哈希）、LDS2 Travel/Visa/Biometrics 三应用（CardAccess、PACE/CA/TA、
  READ/APPEND/SEARCH RECORD、FMM、READ BINARY、UPDATE BINARY + ACTIVATE）、
  `EmrtdLdsParsersIntegrationTest`（PACE→CA→TA 后读 DG1–DG16 并断言字段模型）、
  PACE（3DES/AES-128，MRZ 与 CAN）、LDS1 Chip Authentication（PACE → 主文件 EF.CardSecurity → CA →
  新 SM 下读 DG1）；样例 DG2 约 8 KB（>4096），覆盖流式个性化 + 分页 EF + 大 DG 读回。
  新增 `EmrtdLds2OpsIntegrationTest`（Doc 9303-10 §3.7/§3.8 全部文件命令）、
  `EmrtdLds2AlgorithmsIntegrationTest`（LDS2 的 PACE/CA AES-128、PACE-CAN、TA RSA-PSS）与
  扩展后的 `EmrtdLds2CliIntegrationTest`（`-csca` 报告校验、entry/visa/certificate `-append`）。
- `make test-both-sim` — both 矩阵（EMV 生产 + eMRTD LDS1/LDS2 共存）。
- `EmrtdTaAlgorithmsIntegrationTest`（在 `test-emrtd-{sim,card}` 内）— 同一 LDS1 实例上分别用
  ECDSA 与 RSA-PSS 链做 PACE→CA→TA，并读 CHAT 门控的 DG3/DG4。
- `EmrtdPerfTest`（在套件内）— 打印各算法耗时：AA（随 `sample-<aa>` 变体）、PACE/CA 3DES vs
  AES-128 整段 DG2 读、TA ECDSA vs RSA-PSS；模拟器与真卡可对照。
- 样例按 AA 算法分档：`perso/emrtd/sample-{sha1,sha256,ecdsa256,ecdsa384}.perso`（默认
  `sample-sha256.perso`），由 `make perso-emrtd-emit` 生成；个性化用
  `EMRTD_PERSO_SCRIPT=perso/emrtd/sample-<aa>.perso` 切换。

## 11. LDS2 应用 (Doc 9303-10 §5)

LDS2 是 LDS1 eMRTD 的可选、向后兼容扩展。同一个 `EmrtdApplet` 类服务所有角色；角色在
INSTALL 时由实例 AID 决定（`EmrtdInstallParameters.role()`）：

| 角色 | 实例 AID | 记录 EF（FID / SFI） | 透明 EF（DF 内） |
|------|----------|----------------------|---------|
| Travel Records | `A0 00 00 02 47 20 01` | EF.Certificates `011A`/`1A`、EF.EntryRecords `0101`/`01`、EF.ExitRecords `0102`/`02` | — |
| Visa Records | `A0 00 00 02 47 20 02` | EF.Certificates `011A`/`1A`、EF.VisaRecords `0103`/`03` | — |
| Additional Biometrics | `A0 00 00 02 47 20 03` | EF.Certificates `011A`/`1A` | EF.Biometrics1 `0201`（SFI N/A） |

每个 LDS2 DF 拥有一个 `Lds2FileSystem`：少量 `Lds2TransparentFile`（无固定预算，按 DGI 声明
长度或 UPDATE BINARY 的 File Size DO `'C0'` 增长、上限 32767；内容为 256 B 分页，按需分配、
跨写复用，可选 ACTIVATE 锁）与 `Lds2RecordFile`（受规范记录数/记录长约束的扁平池：Certificates
254/64、记录 900/640 字节，池容量仍是预留的内存预算（Travel Entry/Exit 与 Visa 各 2 KB，
Travel/Visa 的 EF.Certificates 各 2 KB，Biometrics 的 EF.Certificates 1 KB）；记录由 `beginRecord/appendChunk/endRecord`
逐块写入，池字节先写、`used`/`count` 到 `endRecord` 才提交）。LDS2 文件的短 EF 标识为其 FID
的低字节（`0x01 || SFI`，Doc 9303-10 §5.1）。

**结构化读取**：`host/emrtd/lds/lds2/Lds2Record` 按 `Lds2File` 的 EF 类型选择 `TravelRecord`（Table 86）、
`VisaRecord`（Table 90）、`BiometricsRecord`（Table 93）或 `CertificateRecord`（Table 83），
解析顶层 `5F44 || 73 || 5F37 || 5F38`（Visa：`5F28 || 71 || 5F37 || 5F38`；Biometrics：
`7F2E { 5F2E, 5F37, 5F38 }`）并暴露命名字段；`wellFormed` 只在签名、证书引用和必填字段
齐全时为 true。`signedInfoTlv()` 保留卡上原始的 `73`/`71`/`5F2E` 编码（含原 length 字节），
不会因重新编码 BER length 而误验失败。对旧版/不完整记录（例如只有 `5F44 || 5F37` 或裸 X.509）
仍走容错路径并在报告中标 `[incomplete]`，不抛异常；`perso/emrtd/sample-*.perso` 已改为合规多记录。
`PassportReport.lds2Text/Json` 同时输出原始 tag/hex、结构化字段和验签/证书 profile/信任状态；渲染使用 `lds2/Lds2VerificationView`，不直接依赖 `pa`。

**结构化写入**：`TravelRecordBuilder`/`VisaRecordBuilder`/`BiometricsRecordBuilder` 按
Table 86/90/93 的固定 DO 顺序编码，签名覆盖完整 `73`/`71`/`5F2E` DO（RSA 用 SHA256withRSA，
EC 用 SHA256withECDSA），`CertificateRecordBuilder` 生成 `5F3A + 72`，
`Lds2RecordWriter.append` 通过 APPEND RECORD 写入，Additional Biometrics 则通过
UPDATE BINARY + ACTIVATE（`writeBiometrics`）。`Lds2CertificateStore.findOrAppend` 先按
Doc 9303-12 §7.1.2 校验 LDS2 Signer 证书（subject 仅 C/CN、CN≤9、仅 AKI + critical EKU、
`.8.1/.8.2/.8.3`、≤900 B、有效期、CSCA 链），再按 X.509 字节复用已有证书；`5F3A` 的
country/serial 从证书 subject C / serial 推导，不再接受调用方覆盖。`Lds2Verifier`（profile 检查在 `Lds2CertificateProfile`，记录验签在 `Lds2RecordVerifier`）负责
`5F38` → EF.Certificates → X.509 → CSCA 链 → EKU/profile → `5F37` 验签；CLI `lds2 -csca`
和报告输出 `valid/signatureValid/profileValid/trusted`。`Lds2Signature` 按 key 类型尝试
ECDSA/RSA 的 SHA-256/384/512（及 RSA SHA-1）以兼容不带 AlgorithmIdentifier 的记录。
CLI `-append=<json>` 支持 `entry`/`exit`/`visa`/`biometrics`/`certificate`；证书 append 必须
带 `-csca`，签名 append 会在 APPEND 前校验 `-ts-key` 与 `5F38` 证书公钥匹配，并在写入后读回验签。
Travel/Visa 记录上限 **640 B**、记录池 2 KB；EF.Certificates 记录上限 900 B，Travel/Visa 的
记录池 2 KB（可容纳两条接近上限的证书），Biometrics 为 1 KB。`EmrtdLds2WriteIntegrationTest`
用 `perso/emrtd/lds2.crt/key` 签名、APPEND、读回结构化字段并用 EF.Certificates 验签；
`EmrtdLds2OpsIntegrationTest` 另用 `perso/emrtd/lds2-alt.crt/key` 验证实际的新证书追加与 `5F38` 引用。
注意这会增加每包约 5 KB 持久占用，真卡需复测 6F00 余量。

`READ RECORD` 按 Doc 9303-10 §3.7.2 Table 11 使用扩展 Le `00 00 00`（整个记录）；记录长度超过
短 APDU 的 SM 窗口（231/223 B）时，卡侧以 `EmrtdScratch.record`/`recordEnvelope`（各 1 KB，
仅 LDS2 角色分配的持久缓冲）走 `wrapLarge()` 一次返回，覆盖最大 900 B 的 EF.Certificates。短 Le
仍只返回窗口。主机 `LdsReader.RECORD_LE = 65536`，SM DO'97' 的 Le 按 1/2 字节编解码；这一路径
同时保证记录签名所需的完整 `EF.Certificates` 可被读回（见 §2 的 SM 窗口段）。

`READ RECORD(S)` 的 P2 b2b1=01（从 P1 读到末条）由 `LdsReader.readRecordSequence` 驱动，并按
§3.7.2 Table 13 返回整段序列；`EmrtdLds2OpsIntegrationTest` 与单测 `EmrtdCommandTest.readRecordAll`
覆盖该边界。`APPEND RECORD`/`UPDATE BINARY` 的扩展命令数据可接近 900 B：SM 解包在 `raw`（512 B）
不足时回退到仅 LDS2 角色分配的 `recordEnvelope`（1 KB），因此单条证书的 MAC 输入与明文都不需要
额外持久缓冲。

EF.CardAccess `011C` 与 EF.CardSecurity `011D` 属**主文件**（`LdsMfStore`，包内静态、跨
实例共享），不在任何 LDS2 DF 内（Doc 9303-10 §3.11.3/§3.11.4）。EF.CardAccess 恒可
选择/读取；EF.CardSecurity 与所有 LDS2 记录/透明 EF 的访问 **MUST** 先完成 PACE，否则
回 `6982`（Doc 9303-11 §1.2 Note 2 / §4.2 step 3；Doc 9303-10 §3.11.4 Table 34、§5.4）。
SM 建立（BAC/PACE/CA）后收到明文 APDU 即中止会话并回 `6982`（Doc 9303-11 §9.8.3）；
**当前临时放行所有明文命令（互操作排障，见 `EmrtdApplet.processCommand` 的实验注释）**：
明文命令在明文下应答且不中止会话（SSC 不推进、会话密钥保留），之后仍可继续 SM 读；逐命令的
访问控制不变（明文读受保护 DG 仍在 `ReadBinary` 回 `6982`，EF.CardSecurity/LDS2 仍要求 PACE）。

命令：

| INS | 命令 | 说明 |
|-----|------|------|
| `A4` | SELECT FILE | P1=02 按 FID；P1=04 按名：明文由 JCRE 匹配，SM 内到达时由 `EmrtdApplet.selectByName` 匹配并回 FCI（保持会话） |
| `B0` | READ BINARY | 所选透明 EF，或按短 EF 标识寻址（P1 b8=1，P2 偏移） |
| `B2` | READ RECORD | P2 b8-b4 = SFI，b3=1，b2b1 = 单条（00）/ 全部（01）；P1 = 记录号（00 = 当前）；Le 用扩展 `00 00 00`（≤900 B 记录一次返回），短 Le 只回窗口 |
| `E2` | APPEND RECORD | P2 b8-b4 = SFI；满时 `6A84`，记录超 EF 上限时 `6700` |
| `A2` | SEARCH RECORD | 记录处理 DO `7F76`；响应 `7F76 { 51, 02… }`；无匹配时 `6282` |
| `5F` | FILE AND MEMORY MANAGEMENT | P2 选总字节/剩余/已有记录数，在 `7F78` 返回 |
| `D7` | UPDATE BINARY（奇数 INS） | 偏移 DO `54` + 数据 DO `53`（可选 File Size DO `C0` 用于一次分配）；激活后 `6982` |
| `44` | ACTIVATE | 冻结所选的 Additional Biometrics 透明 EF |
| `22`/`86` | MSE:SET KAT / GENERAL AUTHENTICATE | Chip Authentication（§13）、PACE（§16） |

## 12. EF.CardAccess / EF.CardSecurity (Doc 9303-10 §3.11, Doc 9303-11 §9.2)

EF.CardAccess 是公开 DER `SET OF SecurityInfo`；EF.CardSecurity 是 CMS SignedData，其
eContent 为同一 `SET OF SecurityInfo` 加芯片静态 Chip Authentication 公钥。与 EF.SOD 不同，
EF.CardSecurity 存为纯 RFC 3369 SignedData ContentInfo（无外层 `77` 标签，Doc 9303-10
§3.11.4）。EF.CardAccess 属于主文件（Doc 9303-10 §3.11.3）；LDS1 实例在 `011C` 提供它，
LDS2 实例读同一主文件 `LdsMfStore`（见下）。

主机 `SecurityInfo` 层次解析基础 OID 及 profile 字段：`PaceInfo`（version、parameter id）、
`ChipAuthenticationInfo`（version、key id）、`ChipAuthenticationPublicKeyInfo`
（SubjectPublicKeyInfo、key id）、`ActiveAuthenticationInfo`。`CardAccess.selectPace()`
优先 ECDH 通用映射，其次 DH 通用映射；`CardSecurity` 暴露 CMS 签名者证书与 CA 公钥，
`ChipAuthenticationPublicKeyInfo.rawPoint()` 给出用于自包含 ECDH 的未压缩 P-256 点。
EF.CardAccess 与 EF.CardSecurity 由个性化作为透明 EF 存储（DGI = FID）并原样提供；
卡侧无需解析。

EF.CardAccess/EF.CardSecurity 均属主文件（Doc 9303-10 §3.11.3/§3.11.4）。LDS1 把
EF.CardAccess `011C` 放在其 DF catalog（无同 FID 冲突），EF.CardSecurity 用 DGI `FF05`
写入主文件 `LdsMfStore`（`011D`，读访问 PACE）；LDS2 用 DGI `011C`/`011D` 写同一主文件
store，所有实例共享一份 EF.CardAccess/EF.CardSecurity。EF.CardSecurity 必须包含
EF.CardAccess 的 SecurityInfos 与 CA 公钥，故示例中 LDS1 与 LDS2 使用同一 CA 密钥对与
同一份 EF.CardSecurity。

### 12.1 主机读取策略（与 JMRTD 对齐）

- EF.CardAccess/EF.CardSecurity 只在需要 PACE/CA 时读取；`read` 的 BAC 路径**不读取、也不要求**
  这两个文件。BAC-only 证件因此可以直接走 BAC → SM → DG1/DG2/…；`-ca` 本就要求 `-pace`，
  只有带 PACE 的证件才会进入 CA 路径。
- `EmrtdTerminal.selectMf()` 使用 ISO/IEC 7816-4 的 P2=0C（无 FCI）形式，与 JMRTD 一致；
  BAC-only 路径本身不需要 SELECT MF。EF.CardSecurity 通过 `SELECT MF` + `SELECT 011D` 读取
  （Doc 9303-10 §3.11.4）。
- 偏移分块 `READ BINARY` 请求 `Le=256`（短 APDU 最大窗口），由卡按活动 SM profile 截断到
  231/223 B；不以“短块”判 EOF，EOF 接受 0 字节、`6B00`、`6A82`、`6A86`（offset > 0）
  与 `6C00`。JMRTD 用 8 B 预读 + 外层 TLV 长度来请求精确长度；本实现不解析文件长度，
  `Le=256` 让卡直接返回实际长度，既避免指定 Le 大于文件长度触发 `6CXX`、随后 SM 会话
  拒绝续读（`6987`），也对 EF.CVCA 等非 TLV 文件同样适用。
- `Sw.formatWithDescription` 在异常中附带 `6A82`（文件/应用不存在）、`6A86`（P1/P2 不正确）、
  `6D00`（指令不支持）等含义，便于诊断。

## 13. Chip Authentication (Doc 9303-11 §6.2, BSI TR-03110-3 A.4/B.2)

芯片持有静态 P-256 密钥对，其公钥公布在 EF.CardSecurity。终端生成临时 P-256 密钥对，用
`MSE:SET KAT`（P1=41，P2=A6，DO`91`）发送其公钥，双方计算 `Z = ECDH(static_priv,
ephemeral_pub)`。新的安全报文密钥为 `Ks_enc = KDF(Z, 1)`、`Ks_mac = KDF(Z, 2)`，其中
`KDF(Z, c) = SHA-1(Z ‖ 00 00 00 c)`，截断到 16 字节并加奇 DES 奇偶校验（3DES profile）；
发送序列计数器归零，复用现有 `Iso7816Sm`。

**AES-128 profile**（`id-CA-ECDH-AES-CBC-CMAC-128`）：CA v1 的 3DES 走 `MSE:Set KAT`，AES
走 `MSE:SET AT`（P1=41，P2=A4，DO`80'` = CA OID、DO`84'` = keyId）后接 `GENERAL
AUTHENTICATE`（`7C { 80 <临时公钥> }`），**版本 1 不回响应数据**（BSI TR-03110-3 B.2/B.14.1）。
KDF 同为 SHA-1，但**不做 DES 奇偶校验**；CA 后 SM 切到 `Iso7816SmAes`。EF.CardAccess 同时
宣告 3DES 与 AES-128（`cardAccessInfos`），终端按 OID 选择序列。端到端由
`EmrtdChipAuthAesIntegrationTest`（LDS1，jcsl + J3R180）覆盖。

卡只有在 `MSE:SET KAT` 的响应用旧密钥封装后才应用新密钥，故终端可在下一条命令切换 SM。
卡在处理前对终端的临时公钥做结构校验（长度、`0x04` 前缀、两坐标 `< p`，BSI TR-03110-3
A.3.4.1）：`P256.isLessThanP` 用**显式无符号逐字节比较**，不使用 `Util.arrayCompare`——部分
Java Card 平台（含 J3R180/nextgen）按有符号字节比较，会间歇性把合法坐标判为 `>= p` 而回
`6A80`（回归由 `EmrtdChipAuthIntegrationTest`/`EmrtdLds1ChipAuthIntegrationTest` 覆盖）。
CA 私钥标量用 DGI `FF03` 个性化；LDS1 的 EF.CardSecurity 用 DGI `FF05` 写入主文件（§8）。
LDS1 与 LDS2 角色共用同一 CA 实现：LDS1 在 `SELECT MF` 后于主文件 `011D` 读
EF.CardSecurity（读访问 PACE，Doc 9303-10 §3.11.4 Table 34），LDS2 读共享的 MF `011D`。
ECDH + KDF + SM 往返在纯 JVM 中用独立 JCE 密钥对验证（`EmrtdLds2Test`、
`EmrtdPersoStreamTest`），端到端由 `EmrtdChipAuthIntegrationTest`（LDS2）与
`EmrtdLds1ChipAuthIntegrationTest`（LDS1）覆盖；真卡部署依赖其 ECC/`KeyAgreement` 支持
（与 PACE 同一门控，见 [risks.md](../common/risks.md)）。

## 14. DG1–DG16 字段模型 (Doc 9303-10 §4.7)

`LdsFileUtil` 把每个数据组编号映射到 FID 与外层标签（`63`、`76`、`65`–`6E`、`6F`、`70`）。
`LdsDataGroup` 是所有解析器的公共接口：`dg()`、`raw()`（完整 EF）、`status()`
（`OK`/`PARTIAL`/`INVALID`）与 `issues()`；静态 `LdsDataGroup.parse(dg, bytes)` 按号分发。
数据问题只进 `LdsIssue`（稳定 code + 相对 EF 的 offset），不抛异常；`raw` 永远可用。

- **DG1**：`Dg1` + `Mrz`（TD1/TD2/TD3），完整字段、逐项与复合校验位、`LdsDate`；
  旧字段（`documentNumber`/`surname` 等）保留。
- **DG2**：`Dg2` + `FaceImage`，CBEFF（`A1`）+ ISO/IEC 19794-5、多脸、尺寸/格式；
  `image` 仍是第一张脸；无 ISO 头的老 BDB 用签名扫描回退并标 `PARTIAL`。
- **DG3/DG4**：`Dg3`/`Dg4` + `FingerImage`/`IrisImage`，ISO/IEC 19794-4/-6 图像记录、
  指位/眼位/质量/格式；ISO 19794-2 minutiae 记录只保留 raw。
- **DG5/DG7**：`65 { 02, 5F40 }` / `67 { 02, 5F43 }` 的显示肖像/签名列表（无 CBEFF）。
- **DG8/DG9/DG10**：规范标记 “To Be Defined”，只暴露 `02` 实例数与完整模板 TLV。
- **DG11/DG12**：按 Table 71/73 的全部字段；重复项用列表、未知 tag 保留、UTF-8 回退、
  `5F55` 兼容 ASCII 与 BCD。
- **DG13**：签发国自定义，只校验 `6D` 外层并保留 value。
- **DG16**：`70 { 02, A1..An { 5F50..5F53 } }` 多联系人模型。
- **DG14/DG15**：仍由 `SecurityInfo`/`Dg15` 专用解析；通用 `Dg` 作为 raw/TLV 回退。

`Dg` 仍是通用解析器/生成器：识别外层标签，保留原始字节，并按 tag 暴露嵌套值；
`Dg.wrap` 从内层 TLV 列表构造数据组。字段、issue 与限制的完整矩阵见
[`lds-parsers.md`](lds-parsers.md)。

## 15. 主机 CLI

`card42.host.emrtd.cli.Main`（`card42-emrtd-cli.jar` 入口）：

```
Main terminal emrtd read    -host=<spec> -doc=<no> -dob=YYMMDD -doe=YYMMDD [-pace] [-can=<6 digits>] [-ca] [-csca=<cert>] [-json=1]
Main terminal emrtd inspect -host=<spec> [-json=1]
Main terminal emrtd lds2    -host=<spec> [-app=travel|visa|biometrics] \
                            (-pace -doc=<no> -dob=YYMMDD -doe=YYMMDD | -can=<CAN>) \
                            [-ca] [-ta -ta-chain=<file> -ta-key=<hex>] [-csca=<cert>] \
                            [-record=entry|exit|visa|cert|all] [-json=1] \
                            [-append=<json> -ts-key=<pem> [-cert-ref=n] -yes]
Main terminal emrtd apdu    -host=<spec> -apdu=<hex>
Main version | help
```

- `<spec>` 为 `pcsc[:<reader-index>]` 或 `socket:<host>:<port>`；`-csca` 可为证书文件或包含
  CSCA 证书/CRL 的目录。
- `read` 跑 AA（明文）、BAC（或 `-pace`/`-can` 时的 PACE）与 SM，读 DG1/DG2/COM/DG15/SOD，并对照
  `perso/emrtd/` 下的 CSCA 文件验证 PA；BAC 路径不读 EF.CardAccess/EF.CardSecurity，`-ca`
  （需 `-pace`）时才在 SM 建立后读这两个文件并执行 Chip Authentication。输出文本报告，
  `-json=1` 时输出 JSON 对象（证件号、姓名、日期、LDS/Unicode 版本、AA 模长位数）。`-can`
  用 CAN 口令（`DO'83'=02`、`f(CAN)` = 原始 CAN 字符）跑 PACE-CAN，此时可省略
  `-doc/-dob/-doe`。
- `inspect` 无 BAC 读 COM/DG15，报告公开数据。
- `lds2` SELECT 一个 LDS2 DF，先读公开的 EF.CardAccess，再按 `-pace`/`-can` 建立 PACE（LDS2
  记录必须 PACE）；`-ca` 可选 Chip Authentication，`-ta`（需 `-ca`、`-ta-chain`、`-ta-key`）跑
  Terminal Authentication 以获得 LDS2 授权位。`-record=entry|exit|visa|cert|all` 选择记录 EF
  （travel 默认 entry，visa 默认 visa）；输出每个 EF 的 SecurityInfo 与记录（文本或 JSON，
  JSON 含记录 hex 和 `verification`）。`-append=<json>` 用结构化 JSON 生成并写入一条记录
  （`type` = `entry`/`exit`/`visa`/`biometrics`/`certificate`；Travel/Visa/Biometrics 由
  `-ts-key` 的 PKCS#8 EC/RSA PEM 签名，`-cert-ref` 选择 `5F38` 引用；证书记录用
  `certificateFile`，`country`/`serialHex` 可选但必须与证书一致，且必须提供 `-csca`；
  证书已存在时按 X.509 字节复用原记录而不是重复追加）。写入后会读回并用 EF.Certificates
  验签，失败即非零退出。示例见
  `perso/emrtd/append-entry.json`、`append-visa.json`、`append-biometrics.json`、`append-certificate.json`。
- `apdu` 发一条原始 APDU，打印 `SW=` 与响应数据。
- 退出码：`0` 成功，失败非零并输出 `error: <message>`。

## 16. PACE (BSI TR-03110-3 A.3/B.1, Doc 9303-11 §4.4)

PACE（Password Authenticated Connection Establishment）为在 EF.CardAccess 中宣告它的应用
替代 BAC。卡实现 **ECDH 通用映射（generic mapping）** profile，支持 **3DES** 或 **AES-128**
安全报文与 **MRZ**（`DO'83'=01`）或 **CAN**（`DO'83'=02`）口令：`id-PACE-ECDH-GM-3DES-CBC-CBC`
（`0.4.0.127.0.7.2.2.4.2.1`）与 `id-PACE-ECDH-GM-AES-CBC-CMAC-128`
（`0.4.0.127.0.7.2.2.4.2.2`），P-256（标准化域参数 id 12）。MSE:Set AT 的 OID 末字节选择
profile。BAC-only 证件对 `MSE:Set AT` 回 `6D00`/`6A81`；主机异常保留状态字及其说明。

**EF.CardAccess 宣告 3DES 与 AES-128 两个 profile**（`EmrtdPersoExporter.cardAccessInfos`）。
AES-128 一度因真卡上每包开销约比原生 DES retail MAC 高一个数量级（每 231 B `READ BINARY` 约 1.4 s
对约 0.15 s）而停止宣告；`AesCmac` 改为平台 CBC 批量链式后，真卡实测 AES-128 每 `READ BINARY`
约 81 ms、3DES 约 93 ms（DG2 ~8 KB 约 3.1 s / 3.3 s），因此重新宣告，偏好强 profile 的读卡器
（如 ReadID）也能按时读完 DG2（Doc 9303-11 §4.4）。

LDS1 EF.CardAccess 在 `011C` 提供；LDS1 实例带 GP `CardReset`（Default Selected）时可在选
应用前于 MF 层读，选择后始终可读。LDS2 DF 在自己的 EF.CardAccess 中宣告 PACE/CA；PACE
口令编码（FF04/FF06）是卡级值，LDS1 段个性化一次后三个 LDS2 DF 共享（`Pace` 的包级
static，见 §8），LDS2 段可省略、也可写入以覆盖全卡值；CA 另有静态 P-256 标量（FF03）与
EF.CardSecurity。PACE **会话**不共享：选择另一个 DF 会复位该实例的 SM/TA 状态
（`EmrtdApplet.onSelect` → `resetSession()`，ISO/IEC 7816-4），每个 DF 仍须各自完成
PACE（及需要的 TA）。

- PACE 口令编码 f(π)（BSI TR-03110-3 A.2.3 Table 5）：MRZ 为 `SHA-1(MRZ_information)`
  （DGI `FF04`）、CAN 为**原始 CAN 字符**（DGI `FF06`，不是哈希）；卡按 `DO'83'` 选择，
  派生 `K_pi = KDF(f(π), 3) = SHA-1(f(π) ‖ 00 00 00 03)`（基于 SHA-1；仅 3DES 调整 DES
  奇偶校验）。
- **口令编码卡级共享**：`Pace` 的 `f(MRZ)`/`f(CAN)` 是包级 static（四个 eMRTD 实例共用
  一份），LDS1 段个性化一次即对全部 LDS2 DF 生效；LDS2 段写 FF04/FF06 会覆盖全卡值。
  PACE 会话本身不共享（见上，SELECT 复位），每个 DF 各自完成 `MSE:Set AT` 与四步
  `GENERAL AUTHENTICATE`。
- `MSE:Set AT`（P1=41 或 C1，P2=A4）携带 `DO'80'`（PACE OID）与 `DO'83'`（口令引用
  `01` = MRZ、`02` = CAN；缺省为 MRZ）。
- 四步 `GENERAL AUTHENTICATE`（BSI TR-03110-3 B.1）：`DO'80'` 加密 nonce `E(K_pi, s)`、
  `DO'81'`/`DO'82'` 映射公钥、`DO'83'`/`DO'84'` 临时公钥、`DO'85'`/`DO'86'` 认证令牌。
  第 1–3 步用命令链（`CLA=0x10`），第 4 步明文。
- 通用映射用平台 `KeyAgreement.ALG_EC_PACE_GM`（`G' = [s]G + H`）；
  `ALG_EC_SVDP_DH_PLAIN_XY` 给出映射共享点，`ALG_EC_SVDP_DH_PLAIN` 给出会话共享密钥。
  `K_enc = KDF(Z, 1)`、`K_mac = KDF(Z, 2)`；第 3 步后替换会话密钥、SSC 归零。3DES 复用
  `Iso7816Sm`（retail MAC）；AES-128 用 `Iso7816SmAes`（AES-CBC，IV = AES-ECB(K_enc, SSC16)，
  加 AES-CMAC，BSI §F.4.2）。
- J3R180 支持完整 ECC 栈（`ALG_EC_PACE_GM`、`ALG_EC_SVDP_DH_PLAIN_XY`、`ALG_EC_FP` P-256
  密钥生成）；实现前用一次性探针 applet 确认。第三方独立主机库的 `doPACE` 对两种 profile
  均互操作。

- 主机终端实现同一 profile（`host/emrtd/access/Pace.java`）；其通用映射 `G' = [s]G + H`
  使用 `host/common/crypto/P256.java` 的自包含 P-256 运算（仿射点加 + double-and-add 标量乘），
  无需外部 EC provider。CLI 用 `terminal emrtd read -pace` 运行。

## 17. Terminal Authentication（v1, Doc 9303-11 §7.1, BSI TR-03110-3 A.7）

TA 在 PACE 之后把终端授权绑定到 CA 会话，按 CHAT/应用授权位门控 LDS2（Doc 9303-10 §5.4）与
LDS1 的 DG3/DG4。算法为 **ECDSA P-256/SHA-256**（签名在线上是 TR-03111 **plain（r‖s）**），备选
**RSA-PSS-SHA-256**（按证书 `7F49` 公钥 OID 选择；卡侧用 `Signature.ALG_RSA_SHA_256_PKCS1_PSS`，
salt = SHA-256 长度）。卡侧
`Signature.getInstance(ALG_SHA_256, SIG_CIPHER_ECDSA_PLAIN, PAD_NULL)` 直接验 plain，无需
DER 转换。完整决策、APDU 序列与开放点见 [terminal-authentication.md](terminal-authentication.md)。

- **卡侧**（`card/emrtd/ta/TaContext`）：**最多两个 CVCA 信任点**（ICAO Doc 9303-11
  §7.1.4.3）——个性化 DGI `FF07`/`FF09`（`W(65)‖refLen(1)‖CAR‖[effective(6)]‖[auth(4)]`）
  注入初始信任点，运行期
  **CVCA Link Certificate**（CHAT 角色 CVCA、由当前 CVCA 签名）经 `MSE:Set DST` +
  `PSO:Verify Certificate` 校验后写入信任点集；**按 Effective Date 启用**：未到期的信任点不可
  作为 DST 校验键，最新已到期的信任点播种会话授权，且其 Effective Date 前移 ICC 当前日期。
  另有 `MSE:Set AT`(`81A4`)、`EXTERNAL AUTHENTICATE`（`ID_IC‖rIC‖Comp(PKDH,IFD)`）。`ID_IC`
  取 PACE step-3 卡侧临时公钥 x 坐标，`Comp(PKDH,IFD)` 取 CA 终端临时公钥 x 坐标。当前日期
  `FF08`（6 octet 未打包 BCD）用于拒绝过期证书。**TA 状态为包级 static 共享**（一张卡一个
  信任点集/当前日期，同一时刻只选一个实例）；EC/RSA 密钥与 `Signature` 在**安装期**（applet
  构造器 `TaContext.ensureKeys()`）建一次，个性化只写密钥字节、命令路径不分配——J3R180 实测在
  个性化事务内构建会 `6F00`（`docs/specs/common/risks.md` §2/§4）。
- **授权**：`TaContext.effectiveAuth` = 活跃信任点授权 ∧ 每张已验证证书的 CHAT/应用扩展逐位
  AND（App 序号 Travel/Visa/Bio = 1/2/3）；个性化 tail 的 4 字节为
  `[ePassport, Travel, Visa, Bio]`，**三个 LDS2 字节全为 0 时视为 legacy ePassport-only
  脚本并默认 `0x0F`**（单个应用为 0 而其他 LDS2 字节非 0 仍是显式拒绝），避免 TA 成功但所有
  LDS2 访问回 `6982`；`EmrtdApplet.requireLds2Access(bit)` 门控 LDS2 选择/
  读/写/追加，位按文件选：Travel/Visa 的 **EF.Certificates 用 b3/b4**，其余（Entry/Exit/VisaRecords、
  Additional Biometrics）用 b1/b2（Doc 9303-10 §5.4.2 Table 96/97/98）；`requireLds1ChatAccess(fid)`
  在存在信任点时按 ePassport CHAT 位（b1=DG3、b2=DG4）门控 LDS1 的 DG3/DG4 读；无信任点时仅
  强制 PACE（开发配置）。
- **主机**（`host/emrtd/ta/`）：`CvCertificate`/`CvCertificateCodec`/`CvcPrincipal`/`Chat`/
  `CvCertificateBuilder`/`CvChainVerifier`/`TerminalAuth`；demo 链生成器 `TaChain` 在
  `host/emrtd/tools/`；`TerminalAuthenticationInfo`
  接入 `SecurityInfo`/`CardAccess`；`host/common/crypto/Ecdsa` 为自包含 P-256（plain）。
  CLI：`terminal emrtd ta-export -dir=<path>` 生成 demo 链；`terminal emrtd read -pace -ca -ta
  -ta-chain=<file> -ta-key=<hex>` 跑完整 PACE→CA→TA。
- **个性化**：`EmrtdPersoExporter` 按脚本 `@cvca`/`@cvca-rsa`/`@ta-date` 对 LDS1 追写信任点与
  `FF08` 当前日期，并在 EF.CardAccess 中宣告 `TerminalAuthenticationInfo`（`id-TA`，**version 1**，
  默认 FID 故省略 `efCVCA`）。EC 信任点用 `FF07`（+/`FF09`），RSA-PSS 信任点用 `FF0B`（+/`FF0C`，
  `modLen(2)‖modulus‖expLen(2)‖exponent‖refLen(1)‖CAR‖…`）：演示样例**两个信任点并存**（EC 槽 0、
  RSA 槽 1，CAR 不同），因此终端可用任一算法链认证（`EmrtdTaAlgorithmsIntegrationTest`）。
  `EF.CVCA`（LDS1 DF `011C`）由信任点惰性生成，PACE 期间可经 `0x7F4C`→`0x87`/`0x88` 下发 CAR。
- **端到端**：`EmrtdTerminalAuthIntegrationTest`（PACE→CA→TA 后 LDS2 Travel 记录读/追加放行，
  TA 前 `6982`）；`EmrtdLds2*`/`EmrtdChipAuthIntegrationTest` 均加 CA+TA；`EmrtdTaAlgorithmsIntegrationTest`
  在 LDS1 上分别以 ECDSA 与 RSA-PSS 链认证并读 CHAT 门控的 DG3/DG4。TA 的
  `PSO:Verify Certificate`（SM 封装 >255 B，RSA-1024 链可达 ~450 B）走卡侧扩展长度命令接收路径。
  `EmrtdLds2AlgorithmsIntegrationTest` 在 LDS2 上进一步覆盖 PACE/CA AES-128、PACE-CAN 与 RSA-PSS TA；
  `EmrtdLds2OpsIntegrationTest` 用仅含 Travel b1 的终端链验证 b2/b3/b4 均被拒绝（Doc 9303-10 §5.4.2
  Table 96）。CA v1 AES 在 GENERAL AUTHENTICATE 中记录 `Comp(PKDH,IFD)`，否则 TA 的
  `EXTERNAL AUTHENTICATE` 会以全零 key hash 验签失败（6300）。
