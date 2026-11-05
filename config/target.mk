# card42 target versions and real-card capability profile.
#
# JC_TARGET is the converter target platform; JC_API_VERSION selects the
# api_classic-<version>.jar used to compile (see README.md "Configuration").
#
# CARD_TARGET selects the intended card platform.  It controls only build-time
# algorithm selection (the CAP must be built for the card it will run on); the
# default is the Java Card Development Kit Simulator (jcsl), so the CI and
# simulator matrices stay unchanged.  Use `make CARD_TARGET=j3r180 ...` for a
# NXP J3R180 image.
CARD_TARGET ?= jcsl

# Accepted CARD_TARGET values.  Keep the capability table in sync with
# docs/specs/common/cryptography.md §1 and docs/specs/common/toolchain.md §3.
CARD_TARGETS := jcsl j3r180
ifeq ($(filter $(CARD_TARGET),$(CARD_TARGETS)),)
$(error CARD_TARGET must be one of: $(CARD_TARGETS) (got '$(CARD_TARGET)'))
endif

CARD_TARGET_ID := $(if $(filter j3r180,$(CARD_TARGET)),1,0)
# Empty for the default jcsl target (keeps the historical CAP names), a
# "-<target>" suffix otherwise.
CARD_TARGET_SUFFIX := $(if $(filter jcsl,$(CARD_TARGET)),,-$(CARD_TARGET))

# Platform capabilities used by the generated card42.emv/card42.emrtd
# TargetConfig classes.
# jcsl does not implement Signature.ALG_DES_MAC8_ISO9797_1_M2_ALG3; a J3R180
# does.  Both targets implement SignatureMessageRecovery for ISO 9796-2 (the
# J3R180 path was verified with an on-card probe on 2026-11-05).
DES_MAC_ALG3_NATIVE := $(if $(filter j3r180,$(CARD_TARGET)),true,false)
DDA_ISO9796_MR_NATIVE := true

JC_TARGET      ?= 3.0.5
JC_API_VERSION ?= 3.0.5
