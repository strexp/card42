# card42 target versions and real-card capability profiles.
#
# JC_TARGET is the converter target platform; JC_API_VERSION selects the
# api_classic-<version>.jar used to compile (see README.md "Configuration").
#
# CARD_TARGET selects one profile under config/targets/.  A profile carries
# only the CAP suffix and the platform capabilities that the project has
# verified and enabled for that target.  The default remains the Java Card
# Development Kit Simulator (jcsl), so the CI and simulator matrices keep using
# the simulator profile.  Use `make CARD_TARGET=j3r180 ...` for an NXP J3R180
# image.
CARD_TARGET ?= jcsl

TARGET_DIR   := $(CONFIG_DIR)/targets
TARGET_FILES := $(wildcard $(TARGET_DIR)/*.mk)
TARGETS      := $(sort $(notdir $(basename $(TARGET_FILES))))

ifeq ($(strip $(TARGETS)),)
$(error no target profiles found under $(TARGET_DIR))
endif

ifeq ($(filter $(CARD_TARGET),$(TARGETS)),)
$(error CARD_TARGET must be one of: $(TARGETS) (got '$(CARD_TARGET)'))
endif

include $(TARGET_DIR)/$(CARD_TARGET).mk

ifeq ($(origin TARGET_SUFFIX),undefined)
$(error $(CARD_TARGET).mk does not define TARGET_SUFFIX)
endif
ifneq ($(TARGET_SUFFIX),)
ifeq ($(filter -%,$(TARGET_SUFFIX)),)
$(error TARGET_SUFFIX must be empty or start with '-': '$(TARGET_SUFFIX)')
endif
endif

CARD_TARGET_SUFFIX := $(TARGET_SUFFIX)

# The single capability vocabulary.  Add a name here and define the matching
# TARGET_CAP_<name> in every target profile.  A value is true only when the
# algorithm is verified on that target and enabled for this build.
TARGET_CAPABILITIES := DES_MAC_ALG3_NATIVE

$(foreach cap,$(TARGET_CAPABILITIES), \
  $(if $(filter undefined,$(origin TARGET_CAP_$(cap))), \
    $(error $(CARD_TARGET).mk does not define TARGET_CAP_$(cap))) \
  $(if $(filter true false,$(TARGET_CAP_$(cap))),, \
    $(error TARGET_CAP_$(cap) must be true or false, got '$(TARGET_CAP_$(cap))')))

# Reject misspelled or stale capability variables; the profile must describe
# exactly the capability vocabulary above.
TARGET_CAPS_DEFINED := $(patsubst TARGET_CAP_%,%,$(filter TARGET_CAP_%,$(.VARIABLES)))
ifneq ($(sort $(TARGET_CAPS_DEFINED)),$(sort $(TARGET_CAPABILITIES)))
$(error $(CARD_TARGET).mk defines target capabilities '$(TARGET_CAPS_DEFINED)', expected '$(TARGET_CAPABILITIES)')
endif

JC_TARGET      ?= 3.0.5
JC_API_VERSION ?= 3.0.5
