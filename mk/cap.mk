# card42 card-side CAPs: compile once, convert twice (release + debug).
#
# `make` builds BOTH variants.  Every deliverable carries the target suffix
# (jcsl -> -jcsl, j3r180 -> -j3r180) and the debug CAP additionally carries
# -debug; both land flat in $(DELIVERABLES).  CAP_MODE (config/build.mk) only
# selects which variant the deploy/test targets consume -- it never appears in
# a target name, so `make`/`make card` are mode-independent.
#
# The converter's -debug flag (line numbers + local-variable tables, ~20-25%
# larger) is the only difference between the two conversions; they reuse the
# same `javac -g` classes and produce byte-identical .exp files.

CAP_SUFFIX := $(if $(filter release,$(CAP_MODE)),,-debug)

# --- Deliverables (flat) ----------------------------------------------------
COMMON_CAP       := $(DELIVERABLES)/card42-common$(CARD_TARGET_SUFFIX).cap
COMMON_EXP       := $(DELIVERABLES)/card42-common$(CARD_TARGET_SUFFIX).exp
COMMON_CAP_DEBUG := $(DELIVERABLES)/card42-common$(CARD_TARGET_SUFFIX)-debug.cap
COMMON_EXP_DEBUG := $(DELIVERABLES)/card42-common$(CARD_TARGET_SUFFIX)-debug.exp
EMV_CAP          := $(DELIVERABLES)/card42-emv$(CARD_TARGET_SUFFIX).cap
EMV_EXP          := $(DELIVERABLES)/card42-emv$(CARD_TARGET_SUFFIX).exp
EMV_CAP_DEBUG    := $(DELIVERABLES)/card42-emv$(CARD_TARGET_SUFFIX)-debug.cap
EMV_EXP_DEBUG    := $(DELIVERABLES)/card42-emv$(CARD_TARGET_SUFFIX)-debug.exp
EMRTD_CAP        := $(DELIVERABLES)/card42-emrtd$(CARD_TARGET_SUFFIX).cap
EMRTD_EXP        := $(DELIVERABLES)/card42-emrtd$(CARD_TARGET_SUFFIX).exp
EMRTD_CAP_DEBUG  := $(DELIVERABLES)/card42-emrtd$(CARD_TARGET_SUFFIX)-debug.cap
EMRTD_EXP_DEBUG  := $(DELIVERABLES)/card42-emrtd$(CARD_TARGET_SUFFIX)-debug.exp
USIM_CAP         := $(DELIVERABLES)/card42-usim$(CARD_TARGET_SUFFIX).cap
USIM_EXP         := $(DELIVERABLES)/card42-usim$(CARD_TARGET_SUFFIX).exp
USIM_CAP_DEBUG   := $(DELIVERABLES)/card42-usim$(CARD_TARGET_SUFFIX)-debug.cap
USIM_EXP_DEBUG   := $(DELIVERABLES)/card42-usim$(CARD_TARGET_SUFFIX)-debug.exp

# Variant selected by CAP_MODE for deploy/test.
COMMON_CAP_SEL := $(DELIVERABLES)/card42-common$(CARD_TARGET_SUFFIX)$(CAP_SUFFIX).cap
EMV_CAP_SEL    := $(DELIVERABLES)/card42-emv$(CARD_TARGET_SUFFIX)$(CAP_SUFFIX).cap
EMRTD_CAP_SEL  := $(DELIVERABLES)/card42-emrtd$(CARD_TARGET_SUFFIX)$(CAP_SUFFIX).cap
USIM_CAP_SEL   := $(DELIVERABLES)/card42-usim$(CARD_TARGET_SUFFIX)$(CAP_SUFFIX).cap

# --- Compile output (one javac pass per module, shared by both modes) ------
COMMON_BIN   := $(BUILD_DIR)/card/common/bin
EMV_BIN      := $(BUILD_DIR)/card/emv/bin
EMRTD_BIN    := $(BUILD_DIR)/card/emrtd/bin
USIM_BIN     := $(BUILD_DIR)/card/usim/bin
COMMON_STAMP := $(COMMON_BIN)/.compiled
EMV_STAMP    := $(EMV_BIN)/.compiled
EMRTD_STAMP  := $(EMRTD_BIN)/.compiled
USIM_STAMP   := $(USIM_BIN)/.compiled

# --- Converter config (one per module and mode; CONF_RELEASE has no -debug) --
COMMON_CONF         := $(BUILD_DIR)/card42common.conf
COMMON_CONF_RELEASE := $(BUILD_DIR)/card42common-release.conf
EMV_CONF            := $(BUILD_DIR)/card42-emv.conf
EMV_CONF_RELEASE    := $(BUILD_DIR)/card42-emv-release.conf
EMRTD_CONF          := $(BUILD_DIR)/card42-emrtd.conf
EMRTD_CONF_RELEASE  := $(BUILD_DIR)/card42-emrtd-release.conf
USIM_CONF           := $(BUILD_DIR)/card42-usim.conf
USIM_CONF_RELEASE   := $(BUILD_DIR)/card42-usim-release.conf

# --- Raw converter output directories ---------------------------------------
COMMON_RAW         := $(OUT_DIR)/release/card42common/card42/common/javacard
COMMON_RAW_DEBUG   := $(OUT_DIR)/debug/card42common/card42/common/javacard
EMV_RAW            := $(OUT_DIR)/release/card42/emv/javacard
EMV_RAW_DEBUG      := $(OUT_DIR)/debug/card42/emv/javacard
EMRTD_RAW          := $(OUT_DIR)/release/card42/emrtd/javacard
EMRTD_RAW_DEBUG    := $(OUT_DIR)/debug/card42/emrtd/javacard
USIM_RAW           := $(OUT_DIR)/release/card42/usim/javacard
USIM_RAW_DEBUG     := $(OUT_DIR)/debug/card42/usim/javacard

# --- Generated target profiles --------------------------------------------
# Rewritten only when the target capability values change, so switching
# CARD_TARGET forces the applet CAPs to rebuild but repeated builds of one
# target do not.  card42.common stays target-agnostic; each applet package
# gets only the capabilities that this target has verified and enabled.
define emit_target_config
	@mkdir -p $(dir $@)
	@printf '%s\n' \
	  'package $(1);' \
	  '' \
	  '/* Target capabilities: true = verified and enabled. Generated from config/targets/$(CARD_TARGET).mk; do not edit. */' \
	  'public final class TargetConfig {' \
	  $(foreach cap,$(TARGET_CAPABILITIES),"    public static final boolean $(cap) = $(TARGET_CAP_$(cap));") \
	  '' \
	  '    private TargetConfig() {}' \
	  '}' > $@.tmp; \
	if [ ! -f $@ ] || ! cmp -s $@.tmp $@; then \
	  echo "generating $@ (CARD_TARGET=$(CARD_TARGET))"; \
	  mv $@.tmp $@; \
	else \
	  rm -f $@.tmp; \
	fi
endef

$(GEN_EMV_TARGET_SRC): FORCE
	$(call emit_target_config,card42.emv)

$(GEN_EMRTD_TARGET_SRC): FORCE
	$(call emit_target_config,card42.emrtd)

# --- Generated test switch --------------------------------------------------
# Runs on every invocation (FORCE) but only rewrites the file when the value
# actually changed, so it does not force a CAP rebuild when nothing changed.
$(GEN_SRC): FORCE
	@mkdir -p $(dir $@)
	@if [ "$(TEST_CONTACTLESS)" = "1" ]; then v=true; else v=false; fi; \
	if [ ! -f $@ ] || ! grep -q "ALLOW_CONTACTLESS_ON_CONTACT = $$v;" $@; then \
	  echo "generating $@ (ALLOW_CONTACTLESS_ON_CONTACT=$$v)"; \
	  { \
	    echo 'package card42.emv;'; \
	    echo ''; \
	    echo '/* Generated by the Makefile.  Do not edit; see docs/specs/common/architecture.md §7. */'; \
	    echo 'public final class BuildConfig {'; \
	    echo '    /** Test build only: allow CONTACTLESS role instances on the contact interface. */'; \
	    echo "    public static final boolean ALLOW_CONTACTLESS_ON_CONTACT = $$v;"; \
	    echo ''; \
	    echo '    private BuildConfig() {}'; \
	    echo '}'; \
	  } > $@; \
	fi

.PHONY: FORCE
FORCE:

# --- Converter config files -------------------------------------------------
# The "$@" comparison keeps a single printf per module; the -debug line and the
# per-mode -d output dir are the only mode-dependent parts.
$(COMMON_CONF) $(COMMON_CONF_RELEASE): Makefile $(CONFIG_FILES)
	@mkdir -p $(BUILD_DIR)
	@if [ "$@" = "$(COMMON_CONF)" ]; then m=debug; d=-debug; else m=release; d=; fi; \
	printf '%s\n' \
	  '-classdir card/common/bin' \
	  '-exportpath $(abspath $(GPAPI)/exports23)' \
	  '-out CAP EXP JCA' \
	  "-d out/$$m/card42common" \
	  "$$d" \
	  '-target $(JC_TARGET)' \
	  '$(COMMON_PACKAGE_NAME)' \
	  '$(COMMON_PACKAGE_AID) $(COMMON_VERSION)' | sed '/^$$/d' > $@

$(EMV_CONF) $(EMV_CONF_RELEASE): Makefile $(CONFIG_FILES)
	@mkdir -p $(BUILD_DIR)
	@if [ "$@" = "$(EMV_CONF)" ]; then m=debug; d=-debug; else m=release; d=; fi; \
	printf '%s\n' \
	  '-classdir card/emv/bin' \
	  "-exportpath $(abspath $(GPAPI)/exports23):$(abspath $(OUT_DIR))/$$m/card42common" \
	  '-applet $(APPLET_AID) $(APPLET_CLASS)' \
	  '-applet $(DIRECTORY_AID) $(DIRECTORY_CLASS)' \
	  '-out CAP EXP JCA' \
	  "-d out/$$m" \
	  "$$d" \
	  '-target $(JC_TARGET)' \
	  '$(PACKAGE_NAME)' \
	  '$(PACKAGE_AID) $(PACKAGE_VERSION)' | sed '/^$$/d' > $@

$(EMRTD_CONF) $(EMRTD_CONF_RELEASE): Makefile $(CONFIG_FILES)
	@mkdir -p $(BUILD_DIR)
	@if [ "$@" = "$(EMRTD_CONF)" ]; then m=debug; d=-debug; else m=release; d=; fi; \
	printf '%s\n' \
	  '-classdir card/emrtd/bin' \
	  "-exportpath $(abspath $(GPAPI)/exports23):$(abspath $(OUT_DIR))/$$m/card42common" \
	  '-applet $(EMRTD_AID) $(EMRTD_CLASS)' \
	  '-out CAP EXP JCA' \
	  "-d out/$$m" \
	  "$$d" \
	  '-target $(JC_TARGET)' \
	  '$(EMRTD_PACKAGE_NAME)' \
	  '$(EMRTD_PACKAGE_AID) 1.0' | sed '/^$$/d' > $@

$(USIM_CONF) $(USIM_CONF_RELEASE): Makefile $(CONFIG_FILES)
	@mkdir -p $(BUILD_DIR)
	@if [ "$@" = "$(USIM_CONF)" ]; then m=debug; d=-debug; else m=release; d=; fi; \
	printf '%s\n' \
	  '-classdir card/usim/bin' \
	  "-exportpath $(abspath $(GPAPI)/exports23):$(abspath $(OUT_DIR))/$$m/card42common" \
	  '-applet $(USIM_AID) $(USIM_CLASS)' \
	  '-out CAP EXP JCA' \
	  "-d out/$$m" \
	  "$$d" \
	  '-target $(JC_TARGET)' \
	  '$(USIM_PACKAGE_NAME)' \
	  '$(USIM_PACKAGE_AID) $(USIM_PACKAGE_VERSION)' | sed '/^$$/d' > $@

# --- Compile (once per module) ----------------------------------------------
$(COMMON_STAMP): $(CARD_COMMON_SRC)
	@mkdir -p $(COMMON_BIN)
	$(JAVAC) -g -d $(COMMON_BIN) \
	  -cp $(JC_TOOLS_LIB)/api_classic-$(JC_API_VERSION).jar:$(GPAPI)/gpapi-globalplatform.jar \
	  --release $(JAVAC_RELEASE) -Xlint:-options -encoding UTF-8 \
	  $(CARD_COMMON_SRC)
	@touch $@

$(EMV_STAMP): $(CARD_EMV_SRC) $(COMMON_STAMP)
	@mkdir -p $(EMV_BIN)
	$(JAVAC) -g -d $(EMV_BIN) \
	  -cp $(JC_TOOLS_LIB)/api_classic-$(JC_API_VERSION).jar:$(GPAPI)/gpapi-globalplatform.jar:$(COMMON_BIN) \
	  --release $(JAVAC_RELEASE) -Xlint:-options -encoding UTF-8 \
	  $(CARD_EMV_SRC)
	@touch $@

$(EMRTD_STAMP): $(CARD_EMRTD_SRC) $(COMMON_STAMP)
	@if [ -n "$(CARD_EMRTD_SRC)" ]; then \
	  mkdir -p $(EMRTD_BIN); \
	  $(JAVAC) -g -d $(EMRTD_BIN) \
	    -cp $(JC_TOOLS_LIB)/api_classic-$(JC_API_VERSION).jar:$(GPAPI)/gpapi-globalplatform.jar:$(COMMON_BIN) \
	    --release $(JAVAC_RELEASE) -Xlint:-options -encoding UTF-8 \
	    $(CARD_EMRTD_SRC) || exit 1; \
	  touch $@; \
	fi

$(USIM_STAMP): $(CARD_USIM_SRC) $(COMMON_STAMP)
	@mkdir -p $(USIM_BIN)
	$(JAVAC) -g -d $(USIM_BIN) \
	  -cp $(JC_TOOLS_LIB)/api_classic-$(JC_API_VERSION).jar:$(GPAPI)/gpapi-globalplatform.jar:$(COMMON_BIN) \
	  --release $(JAVAC_RELEASE) -Xlint:-options -encoding UTF-8 \
	  $(CARD_USIM_SRC)
	@touch $@

# --- Convert + flatten ------------------------------------------------------
# Grouped targets: the recipe runs once and produces both the CAP and its .exp.
$(COMMON_CAP) $(COMMON_EXP) &: $(COMMON_STAMP) $(COMMON_CONF_RELEASE)
	@mkdir -p $(DELIVERABLES)
	rm -rf $(OUT_DIR)/release/card42common
	cd $(BUILD_DIR) && JAVA_HOME="$(JAVA_HOME)" $(CONVERTER) -config card42common-release.conf
	cp $(COMMON_RAW)/common.cap $(COMMON_CAP)
	cp $(COMMON_RAW)/common.exp $(COMMON_EXP)

$(COMMON_CAP_DEBUG) $(COMMON_EXP_DEBUG) &: $(COMMON_STAMP) $(COMMON_CONF)
	@mkdir -p $(DELIVERABLES)
	rm -rf $(OUT_DIR)/debug/card42common
	cd $(BUILD_DIR) && JAVA_HOME="$(JAVA_HOME)" $(CONVERTER) -config card42common.conf
	cp $(COMMON_RAW_DEBUG)/common.cap $(COMMON_CAP_DEBUG)
	cp $(COMMON_RAW_DEBUG)/common.exp $(COMMON_EXP_DEBUG)

$(EMV_CAP) $(EMV_EXP) &: $(EMV_STAMP) $(COMMON_CAP) $(EMV_CONF_RELEASE)
	@mkdir -p $(DELIVERABLES)
	rm -rf $(OUT_DIR)/release/card42/emv
	cd $(BUILD_DIR) && JAVA_HOME="$(JAVA_HOME)" $(CONVERTER) -config card42-emv-release.conf
	cp $(EMV_RAW)/emv.cap $(EMV_CAP)
	cp $(EMV_RAW)/emv.exp $(EMV_EXP)

$(EMV_CAP_DEBUG) $(EMV_EXP_DEBUG) &: $(EMV_STAMP) $(COMMON_CAP_DEBUG) $(EMV_CONF)
	@mkdir -p $(DELIVERABLES)
	rm -rf $(OUT_DIR)/debug/card42/emv
	cd $(BUILD_DIR) && JAVA_HOME="$(JAVA_HOME)" $(CONVERTER) -config card42-emv.conf
	cp $(EMV_RAW_DEBUG)/emv.cap $(EMV_CAP_DEBUG)
	cp $(EMV_RAW_DEBUG)/emv.exp $(EMV_EXP_DEBUG)

$(EMRTD_CAP) $(EMRTD_EXP) &: $(EMRTD_STAMP) $(COMMON_CAP) $(EMRTD_CONF_RELEASE)
	@if [ -n "$(CARD_EMRTD_SRC)" ]; then \
	  mkdir -p $(DELIVERABLES); \
	  rm -rf $(OUT_DIR)/release/card42/emrtd; \
	  ( cd $(BUILD_DIR) && JAVA_HOME="$(JAVA_HOME)" $(CONVERTER) -config card42-emrtd-release.conf ); \
	  cp $(EMRTD_RAW)/emrtd.cap $(EMRTD_CAP); \
	  cp $(EMRTD_RAW)/emrtd.exp $(EMRTD_EXP); \
	fi

$(EMRTD_CAP_DEBUG) $(EMRTD_EXP_DEBUG) &: $(EMRTD_STAMP) $(COMMON_CAP_DEBUG) $(EMRTD_CONF)
	@if [ -n "$(CARD_EMRTD_SRC)" ]; then \
	  mkdir -p $(DELIVERABLES); \
	  rm -rf $(OUT_DIR)/debug/card42/emrtd; \
	  ( cd $(BUILD_DIR) && JAVA_HOME="$(JAVA_HOME)" $(CONVERTER) -config card42-emrtd.conf ); \
	  cp $(EMRTD_RAW_DEBUG)/emrtd.cap $(EMRTD_CAP_DEBUG); \
	  cp $(EMRTD_RAW_DEBUG)/emrtd.exp $(EMRTD_EXP_DEBUG); \
	fi

$(USIM_CAP) $(USIM_EXP) &: $(USIM_STAMP) $(COMMON_CAP) $(USIM_CONF_RELEASE)
	@mkdir -p $(DELIVERABLES)
	rm -rf $(OUT_DIR)/release/card42/usim
	cd $(BUILD_DIR) && JAVA_HOME="$(JAVA_HOME)" $(CONVERTER) -config card42-usim-release.conf
	cp $(USIM_RAW)/usim.cap $(USIM_CAP)
	cp $(USIM_RAW)/usim.exp $(USIM_EXP)

$(USIM_CAP_DEBUG) $(USIM_EXP_DEBUG) &: $(USIM_STAMP) $(COMMON_CAP_DEBUG) $(USIM_CONF)
	@mkdir -p $(DELIVERABLES)
	rm -rf $(OUT_DIR)/debug/card42/usim
	cd $(BUILD_DIR) && JAVA_HOME="$(JAVA_HOME)" $(CONVERTER) -config card42-usim.conf
	cp $(USIM_RAW_DEBUG)/usim.cap $(USIM_CAP_DEBUG)
	cp $(USIM_RAW_DEBUG)/usim.exp $(USIM_EXP_DEBUG)

# --- Aggregates -------------------------------------------------------------
.PHONY: card card-common card-emv card-emrtd card-usim cap classes convert verify

# card-common/card-emv/card-emrtd/card-usim build both variants of one module;
# `card` builds all four (and thus the two full sets).
card: card-common card-emv card-emrtd card-usim
card-common: $(COMMON_CAP) $(COMMON_CAP_DEBUG)
card-emv: $(EMV_CAP) $(EMV_CAP_DEBUG)
card-emrtd: $(EMRTD_CAP) $(EMRTD_CAP_DEBUG)
card-usim: $(USIM_CAP) $(USIM_CAP_DEBUG)
cap: card
classes: card
convert: card

# Verify every export file (release + debug; the .exp content is identical).
verify: card
	@for exp in $(COMMON_EXP) $(EMV_EXP) $(EMRTD_EXP) $(USIM_EXP) \
	            $(COMMON_EXP_DEBUG) $(EMV_EXP_DEBUG) $(EMRTD_EXP_DEBUG) $(USIM_EXP_DEBUG); do \
	  if [ -f "$$exp" ]; then \
	    JAVA_HOME="$(JAVA_HOME)" $(VERIFYEXP) $(abspath $$exp) || exit 1; \
	  fi; \
	done
