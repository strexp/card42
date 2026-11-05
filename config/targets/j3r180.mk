# Target: NXP J3R180.
#
# Capability values are true only when the algorithm is verified on this
# target and enabled for this build.  false selects the portable/fallback
# path or disables the feature.
TARGET_SUFFIX := -j3r180

# Verified on J3R180 with AlgTest 1.8.4 and an on-card probe (2026-11-05).
TARGET_CAP_DES_MAC_ALG3_NATIVE := true
