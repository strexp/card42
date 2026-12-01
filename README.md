# card42

card42 is an EMV + eMRTD toolkit with a USIM module. It ships a shared card-side
library CAP, two production card-side applets, a standalone USIM applet CAP and
seven host artifacts (a shared library, three business libraries and their CLIs):

| Deliverable | Location | Artifact |
|-------------|----------|----------|
| Shared Java Card library (no applet) | `card/common/` | `card42-common-<target>.cap` / `.exp` |
| EMV Java Card applet | `card/emv/` | `card42-emv-<target>.cap` |
| eMRTD (ICAO 9303) Java Card applet | `card/emrtd/` | `card42-emrtd-<target>.cap` |
| USIM Java Card applet (no `uicc.*` runtime required) | `card/usim/` | `card42-usim-<target>.cap` |
| USIM host library (codec/crypto/terminal) | `host/usim/` (not `cli/`) | `card42-usim.jar` |
| USIM host CLI | `host/usim/cli/` | `card42-usim-cli.jar` |
| Host common library (transport/codec/crypto/util) | `host/common/` | `card42-common.jar` |
| EMV host library (stack + kernels) | `host/emv/` (not `cli/`) | `card42-emv.jar` |
| eMRTD host library (stack) | `host/emrtd/` (not `cli/`) | `card42-emrtd.jar` |
| EMV host CLI | `host/emv/cli/` | `card42-emv-cli.jar` |
| eMRTD host CLI | `host/emrtd/cli/` | `card42-emrtd-cli.jar` |

The business CAPs and jars depend on the shared library/common module.  All
class AIDs derive from the shared private RID `CARD42_RID = 43 41 52 44 42`
("CARDB", configurable in `config/ids.mk`); PSE / PPSE and the ICAO LDS1 DF name
use their standard alias RIDs.

## Scope

**EMV** (`card42-emv`): a minimal EMV payment card — SDA/DDA/CDA offline data
authentication, offline PIN (plaintext and enciphered), issuer authentication,
EMV secure messaging, post-issuance commands and EMV CPS v2.0 personalization —
exposing a contactless Entry Point via a PPSE.  Baseline: **EMV v4.4 Book 1–4
(2022-10)** with **EMV CPS v2.0 (2021-08)** personalization; the contactless
Entry Point implements the **EMV Contactless Book B v2.12** PPSE/combination
subset plus the Book A configuration/pre-processing (Combination Table, Entry
Point Configuration, Pre-Processing Indicators) and the Book B SPI (Annex C);
the kernels reference **Book C-8 v1.2** conceptually.  Default cryptogram
profile CV '5' (3DES), optional CV '6' (AES-128).  The reference host stack
implements both a contact terminal kernel (`ContactKernel`, PSE / direct ADF)
and a contactless one (`ContactlessKernel`, PPSE Entry Point state machine),
sharing one `TransactionFlow`.

**eMRTD** (`card42-emrtd`): ICAO 9303 — the LDS1 file system, **Basic Access
Control**, **ISO/IEC 7816-4 secure messaging**, **Passive Authentication**,
**Active Authentication**, the LDS2 applications (Travel/Visa/Additional
Biometrics records and transparent files), **EF.CardAccess/EF.CardSecurity**
parsing, the **structured LDS field model** for DG1–DG16 and LDS2 Visa MRV
([`lds-parsers.md`](docs/specs/emrtd/lds-parsers.md)) and **Chip
Authentication** (ECDH); plus **PACE** (ECDH generic mapping,
3DES and AES-128, MRZ password).  See [`docs/specs/emrtd/`](docs/specs/emrtd/).
EAC 1.11 additional biometric encryption is out of ICAO scope (Doc 9303-11 §7.2
defines no algorithm), see
[`algorithm-support.md`](docs/specs/emrtd/algorithm-support.md) §5.

**USIM (phases 0–2 complete)** (`card42-usim`): a dependency-free USIM applet for
the current J3R180, without `uicc.*` imports. It provides the MF/ADF file tree
with FCP/SFI/path selection, transparent and linear-fixed EFs, PIN1/PIN2/ADM
access control, GP personalization, and 3G/EPS/5G `AUTHENTICATE` with Milenage,
SQN freshness windows and AUTS resynchronisation. USAT/CAT, GSM context, ISIM,
SUCI/TUAK and additional logical channels are out of scope. See
[`docs/specs/usim/phase0.md`](docs/specs/usim/phase0.md) and
[`docs/specs/usim/phase12.md`](docs/specs/usim/phase12.md).

## Prerequisites

- A **full JDK** (must contain `bin/javac`; JDK 21 and 25 are known to work).
- Oracle **Java Card Development Kit Tools** and **Simulator**, unpacked under `tools/`.
- **GlobalPlatformPro** at `/usr/share/java/globalplatformpro/gp.jar` (drives both
  simulator and real-card deployment/personalization).
- The reference standards and the toolchain versions are listed in
  [`tools/README.md`](tools/README.md).

Details and tunables: [`docs/specs/common/toolchain.md`](docs/specs/common/toolchain.md) §1–§3.

## Repository layout

```
Makefile      Top level: includes config/*.mk and mk/*.mk, plus `all`/`clean`/`help`
mk/           Build rules (one file per category): paths, cap, host, sim,
              deploy, test, unit
card/common   Shared Java Card library (`card42.common`)
card/emv      EMV applet (`card42.emv`), depends on card/common
card/emrtd    eMRTD LDS1/LDS2 applet (`card42.emrtd`), depends on card/common
card/usim     USIM applet (`card42.usim`), depends on card/common
host/common   Shared host library (`card42.host.common`)
host/usim     USIM host library + CLI (`card42.host.usim`)
host/emv      EMV host library + CLI (`card42.host.emv`; `cli/` = the CLI jar)
host/emrtd    eMRTD host library + CLI (`card42.host.emrtd`; `cli/` = the CLI jar)
test/common   Shared fixtures/stubs, the pure-JVM runner + common suites,
              and the media-neutral integration support
test/emv      EMV unit + integration suites
test/emrtd    eMRTD unit + integration suites
test/usim     USIM unit + integration suites (file system, AKA, personalization)
perso/usim    USIM personalization sample (test PLMN and public vectors only)
perso/emv     EMV personalization scripts and key profiles
perso/emrtd   eMRTD personalization scripts, CSCA/DSC/LDS2 Signer fixtures
deploy/       deploy.conf (both), deploy-emv.conf, deploy-emv-test.conf,
              deploy-emrtd.conf, deploy-usim.conf (standalone phase 0)
config/       Tunable build/toolchain/target/ids/simulator/card defaults
docs/         specs/{common,emv,emrtd} (current design)
tools/        Reference standards, Java Card Dev Kit Tools/Simulator, toolchain
              (git-ignored); GlobalPlatformPro is system-provided at
              /usr/share/java/globalplatformpro/gp.jar
build/        Generated output (git-ignored): deliverables/ (both CAP variants
              and the five jars) plus intermediate classes
```

The full module, package and source layout is in
[`docs/specs/common/architecture.md`](docs/specs/common/architecture.md).

## Build and test

```
make                 # debug + release CAPs and the five host jars
make verify          # verify every generated export file
make targets         # print the target capability matrix
make targets-check   # validate every target profile
make test-unit       # pure-JVM unit tests (no simulator required)
make test-unit-emv   # common guards + EMV unit suites
make test-unit-emrtd # common guards + eMRTD unit suites
make test-unit-common # shared/common unit suites only
make test-both-sim   # both matrix: EMV + eMRTD coexist (no EMV card-block)
make test-emv-sim    # EMV matrix: deploy + personalize + every EMV suite
make test-emrtd-sim  # eMRTD matrix: LDS1 + LDS2 + BAC + SM + PA + AA + PACE
make CAP_MODE=release test-emv-sim  # run the matrix with the release CAPs
make TEST_CONTACTLESS=1 test-emv-sim  # contactless flow via the PPSE (test build)
make CARD_TARGET=j3r180 card-emv-install card-emv-perso  # NXP J3R180 image
make CARD_TARGET=j3r180 card-usim  # build the USIM image (no card write)
make test-unit-usim  # USIM pure-JVM unit suites
make test-usim-sim   # USIM file system + AKA + phase-0 simulator suites
make card-usim-install USIM_LOAD_COMMON=0 card-usim-perso  # real-card deploy + personalize (confirmed)
make test-usim-card CARD_HOST=pcsc:1  # real-card suites on the contact ICC slot
make clean           # remove the build directory
```

One `make` produces both CAP variants under `build/deliverables/`: the release
CAPs (no converter `-debug`) and the debug CAPs (`*-debug.cap`).  Every CAP
carries the selected target's suffix (`jcsl` → `card42-emv-jcsl.cap`, `j3r180`
→ `card42-emv-j3r180.cap`), so the simulator and real-card images can never be
mixed up.  `CARD_TARGET` (default `jcsl`) selects the compile-time card profile;
`make targets` prints the effective capability matrix and `make targets-check`
validates every profile.  `CAP_MODE` (default `debug`) selects which variant the
`sim-*`/`card-*`/`test-*` targets deploy and test; it never appears in a target
name.  The install/perso/test targets share one shape for every module keyword
`<mod>` = `emv` | `emrtd` | `both`:

```
make sim-<mod>-install / sim-<mod>-perso     simulator: load + create / store data
make card-<mod>-install / card-<mod>-perso   real card: load + create / store data
make test-<mod>-sim[-run S=]                 simulator integration suites
make test-<mod>-card[-run S=]                real-card integration suites
```

`build/deliverables/` also holds the host libraries `card42-common.jar` /
`card42-emv.jar` / `card42-emrtd.jar` (for third-party applications) and the
runnable CLIs `card42-emv-cli.jar` / `card42-emrtd-cli.jar`
(`java -jar ... <command> <subcommand>`, e.g. `perso export`, `terminal pay`,
`terminal emrtd read`).  When driving the simulator's socket transport, use
`java -cp ... card42.host.emv.cli.Main ...` instead of `-jar` so the simulator
socket provider is visible (see toolchain.md §7.1).  The complete target list, simulator and real-card
workflows, configuration variables and CLI usage are in
[`docs/specs/common/toolchain.md`](docs/specs/common/toolchain.md).

## Documentation

| Document | Contents |
|----------|----------|
| [`docs/specs/common/`](docs/specs/common/) | Shared design: architecture, toolchain, cryptography, research notes, risks |
| [`docs/specs/emv/`](docs/specs/emv/) | EMV: personalization, transaction flow, contact kernel, contactless Entry Point/PPSE |
| [`docs/specs/emrtd/`](docs/specs/emrtd/) | eMRTD: LDS1/LDS2, BAC, secure messaging, PA, AA, Chip Authentication, PACE, personalization |
| [`docs/specs/usim/phase0.md`](docs/specs/usim/phase0.md) | USIM phase-0 evidence and transport gates |
| [`docs/specs/usim/phase12.md`](docs/specs/usim/phase12.md) | USIM phases 1–2 design: file system, PIN, personalization, AKA, CLI, verification |
| [`TODO.emv.md`](TODO.emv.md) / [`TODO.emrtd.md`](TODO.emrtd.md) | Pending work per module |
| [`TODO.usim.md`](TODO.usim.md) | Planned USIM module: J3R180 feasibility gates, roadmap to test-network and handset interoperability |

## License

LGPL 2.1 — see [`LICENSE`](LICENSE).
