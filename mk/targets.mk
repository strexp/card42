# Target profile inspection and validation.
#
# target profiles live in config/targets/*.mk.  `make targets` prints the
# effective matrix; `make targets-check` parses every profile and guards
# against stale or misspelled target capability identifiers.

.PHONY: targets targets-check target-row target-check-one print-target-suffix

targets:
	@printf 'target\tsuffix'
	@$(foreach cap,$(TARGET_CAPABILITIES),printf '\t%s' '$(cap)';)
	@printf '\n'
	@for t in $(TARGETS); do \
	  $(MAKE) --no-print-directory CARD_TARGET=$$t target-row || exit 1; \
	done

target-row:
	@printf '%s\t%s' '$(CARD_TARGET)' '$(CARD_TARGET_SUFFIX)'
	@$(foreach cap,$(TARGET_CAPABILITIES),printf '\t%s' '$(TARGET_CAP_$(cap))';)
	@printf '\n'

targets-check:
	@set -e; \
	for t in $(TARGETS); do \
	  $(MAKE) --no-print-directory CARD_TARGET=$$t target-check-one; \
	done
	@set -e; \
	suffixes=""; \
	for t in $(TARGETS); do \
	  s=$$($(MAKE) --no-print-directory CARD_TARGET=$$t print-target-suffix); \
	  s=$${s:-<default>}; \
	  case " $$suffixes " in \
	    *" $$s "*) echo "duplicate target suffix: '$$s'" >&2; exit 1;; \
	  esac; \
	  suffixes="$$suffixes $$s"; \
	done
	@test ! -e $(GEN_DIR)/card42/common/TargetConfig.java || { \
	  echo "stale generated target config: $(GEN_DIR)/card42/common/TargetConfig.java" >&2; \
	  exit 1; \
	}
	@if grep -RIn --exclude-dir=.git --exclude=targets.mk \
	    -E 'TARGET_JCSL|TARGET_J3R180|TargetConfig\.TARGET|DDA_ISO9796_MR_NATIVE|CARD_TARGET_ID|TARGET_ID' \
	    card config mk host test Makefile README.md .github docs/specs; then \
	  echo 'obsolete target-config symbol found (see matches above)' >&2; \
	  exit 1; \
	fi
	@if grep -RIn --exclude-dir=.git --exclude=targets.mk -E 'new RetailMac\(\)' \
	    card config mk host test Makefile; then \
	  echo 'obsolete no-argument RetailMac constructor found (see matches above)' >&2; \
	  exit 1; \
	fi

target-check-one:
	@case '$(CARD_TARGET_SUFFIX)' in \
	  ''|'-'*) ;; \
	  *) echo "invalid suffix for $(CARD_TARGET): '$(CARD_TARGET_SUFFIX)'" >&2; exit 1;; \
	esac

print-target-suffix:
	@printf '%s\n' '$(CARD_TARGET_SUFFIX)'
