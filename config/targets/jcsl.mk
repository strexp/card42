# Target: Java Card Development Kit Simulator (default).
#
# Capability values are true only when the algorithm is verified on this
# target and enabled for this build.  false selects the portable/fallback
# path or disables the feature.
TARGET_SUFFIX := -jcsl

# jcsl does not implement Signature.ALG_DES_MAC8_ISO9797_1_M2_ALG3.
TARGET_CAP_DES_MAC_ALG3_NATIVE := false
