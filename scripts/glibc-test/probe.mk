# purelibc glibc-testsuite probe.
#
# Read after a glibc subdirectory Makefile, in a glibc build tree configured
# the way the harness runs the suite (hardened: stack protector, fortify, PIE):
#
#   make -f Makefile -f probe.mk objdir=<build> purelibc-probe-dir=<dir> \
#        [purelibc-objects='<obj> ...'] [purelibc-links='<mod>.so ...'] \
#        purelibc-probe
#
# It writes the parameters glibc's own `make check` uses, one value per file,
# exactly as glibc's Makefiles evaluate them, with `$@`, `$(@F)`, `$<` and
# `$(suffix $@)` those of the real target:
#
#   link/<test>/         every official test of the subdirectory
#     kinds              tests, tests-static, tests-internal, tests-container,
#                        xtests, xtests-static, test-srcs, tests-printers
#     ldlink             link flags of the test's link mode
#     env                run-program-env and <test>-ENV (shell text)
#     args               <test>-ARGS (shell text)
#   link/<module>.so/    each module named in purelibc-links
#     ldflags            LDFLAGS.so LDFLAGS-<module>.so
#     ldlibs             LDLIBS-<module>.so
#   obj/<object>.d/      each object named in purelibc-objects (foo.o, foo.os, foo.oS)
#     source             the source file (subdirectory, sysdeps or objpfx), or empty
#     cflags             compile flags of a C/C++ source ($(compile.c) / $(compile.cc))
#     asflags            compile flags of an assembler source ($(compile.S))
#
# The subdirectory's tests-special targets, modules, the locales its tests
# need and the headers it installs go to .special, .modules, .locales and
# .headers. Values are written with $(file),
# never through the shell, so they arrive verbatim.

purelibc-kinds := tests tests-static xtests xtests-static tests-internal \
		  tests-container test-srcs tests-printers
purelibc-names := $(sort $(foreach k,$(purelibc-kinds),$($(k))))

purelibc-source = $(firstword $(wildcard \
	$(foreach e,c cc S s,$(1).$(e)) \
	$(foreach d,$(+sysdep_dirs),$(foreach e,c cc S s,$(d)/$(1).$(e))) \
	$(foreach e,c cc S s,$(objpfx)$(1).$(e))))

purelibc-kinds-of = $(strip $(foreach k,$(purelibc-kinds),$(if $(filter $(1),$($(k))),$(k))))

purelibc-static-of = $(filter $(1),$(tests-static) $(xtests-static))

purelibc-targets := $(addprefix $(purelibc-probe-dir)/link/,$(purelibc-names) $(purelibc-links)) \
		    $(addprefix $(purelibc-probe-dir)/obj/,$(purelibc-objects))

# Always rewritten (the harness may have created a target's directory), yet
# not .PHONY, which would bypass the pattern rules below.
.PHONY: purelibc-probe purelibc-force
$(purelibc-targets): purelibc-force
purelibc-force: ;

purelibc-probe: $(purelibc-targets)
	$(file >$(purelibc-probe-dir)/.special,$(tests-special))
	$(file >$(purelibc-probe-dir)/.modules,$(modules-names))
	$(file >$(purelibc-probe-dir)/.locales,$(LOCALES))
	$(file >$(purelibc-probe-dir)/.headers,$(headers))
	@:

# Link parameters: the target's file name is the program or module, so
# LDFLAGS-$(@F) and friends expand as for the real link.
$(purelibc-probe-dir)/link/%:
	$(shell mkdir -p $@)
	$(if $(filter %.so,$(@F)), \
	  $(file >$@/ldflags,$(LDFLAGS.so) $(LDFLAGS-$(@F:%.so=%).so)) \
	  $(file >$@/ldlibs,$(LDLIBS-$(@F:%.so=%).so)), \
	  $(file >$@/kinds,$(call purelibc-kinds-of,$(@F))) \
	  $(file >$@/ldlink,$(if $(call purelibc-static-of,$(@F)),$(+link-static-before-inputs) $(if $($(@F)-no-pie),$(no-pie-ldflag),$(static-pie-ldflag)),$(+link-tests-before-inputs))) \
	  $(file >$@/env,$(run-program-env) $($(@F)-ENV)) \
	  $(file >$@/args,$($(@F)-ARGS)))
	@:

# Compile parameters: the prerequisite is the real source, so $<, $(<F) and
# $(suffix $@) select the same CFLAGS-/CPPFLAGS-/ASFLAGS- entries as glibc's
# compile rules. `override CFLAGS` already folds in CFLAGS-$(@F)/$(<F).
#
# Target-specific `$(objpfx)foo.o: CFLAGS += …` does not apply to the probe
# path. Mirror glibc attachments that need `-fno-builtin`:
#   • tgmath3: GCC otherwise turns `__builtin_tgmath` selections into hardware
#     ops and the interceptor never runs (`called_mant_dig == 0`).
#   • libm-test `test-*`: without this, GCC inlines `ceil`/`floor`/… as
#     ROUNDSD/FRINT*, which on x86 sets FE_INEXACT and skips our libm.
# Do not fold in the rest of `libm-test-no-inline-cflags` (errno/math macros).
ifneq ($(tgmath3-macro-tests),)
$(foreach t,$(tgmath3-macro-tests),$(eval $(purelibc-probe-dir)/obj/$(t).o: CFLAGS += -fno-builtin))
endif
# Math libm-tests that must call our libm. On x86, GCC builtins otherwise
# skip soft-fp and can set the wrong exception flags:
#   • Integer-valued ops: ROUNDSD/ROUNDSS set FE_INEXACT.
#   • Classification: `__builtin_isnan`/`isinf`/`fpclassify` load x87
#     pseudo-encodings into the FPU and raise FE_INVALID.
#   • `sqrt`/`sqrtl`: x87 `fsqrt` sets PE even for exact perfect squares
#     (glibc `sqrt (0x1.9f24p+12)` expects no FE_INEXACT).
# Do not blanket every `test-*` — that forces soft `fma` and exposes separate
# tininess/UF gaps still covered by hardware FMA on aarch64.
ifeq ($(subdir),math)
purelibc-nobuiltin-tests := $(sort $(foreach t,$(tests) $(tests-static),$(foreach s,ceil floor trunc round roundeven rint nearbyint fma sqrt isnan isinf fpclassify finite isfinite issignaling isnormal signbit iscanonical canonicalize,$(filter %-$(s) $(s) %-$(s)f %-$(s)l,$(t)))) test-canonical-ldbl-96)
$(foreach t,$(purelibc-nobuiltin-tests),$(eval $(purelibc-probe-dir)/obj/$(t).o: CFLAGS += -fno-builtin))
endif

.SECONDEXPANSION:
$(purelibc-probe-dir)/obj/%: $$(call purelibc-source,$$(basename $$(notdir $$*)))
	$(shell mkdir -p $@.d)
	# Drop any prior `resolved` marker from record-cc: this rule rewrites
	# cflags/asflags as space-separated Make text, which must be shlex'd.
	$(shell rm -f $@.d/resolved)
	$(file >$@.d/source,$(abspath $(filter-out purelibc-force,$<)))
	$(file >$@.d/cflags,$(if $(filter %.cc,$<),$(CXXFLAGS) $(CPPFLAGS),$(CFLAGS) $(CPPFLAGS)))
	$(file >$@.d/asflags,$(CPPFLAGS) $(S-CPPFLAGS) $(ASFLAGS) $(ASFLAGS-$(suffix $(notdir $*))) $(sysdep-ASFLAGS) $(ASFLAGS-$(<F)) $(ASFLAGS-$(notdir $*)))
	@:
