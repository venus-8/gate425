# App build. `make help` lists the targets.

.DEFAULT_GOAL := help

JOBS ?= 4
# Minutes without a finished test before scripts/test-run.sh kills the run.
# Before the first test the watchdog uses its own build window.
UNIT_STALL_MIN ?= 1

# Ad-hoc signing is a different app from the team build that owns the
# app.gate425 container and keychain. Every unsigned target passes this id.
UNSIGNED_APP_ID := app.gate425.unsigned
TEST_LOCALE := -testLanguage en -testRegion US

# ONLY replaces the suite filter. xcodebuild unions -only-testing flags, so
# leaving the suite-wide one in place would still run the whole suite.
ONLY ?=
suite_filter = $(if $(strip $(ONLY)),$(foreach spec,$(ONLY),-only-testing:$(spec)),$(1))

.PHONY: help setup generate build debug test policy policy-check l10n-check l10n-sort

help:
	@echo "Targets (Makefile):"
	@echo "  setup        install the xcstrings clean filter (once per clone)"
	@echo "  generate     xcodegen generate (project.yml -> Gate425.xcodeproj, refreshes Config/Version.xcconfig)"
	@echo "  build        unsigned Debug build; regenerates the project only when stale (= debug)"
	@echo "  debug        same as build. Product is in Xcode's default DerivedData (executable Gate425Main; CLI gate425)"
	@echo "  test         Gate425Tests via scripts/test-run.sh (log in build-logs/). Unsigned, app.gate425.unsigned. ONLY=Target/test replaces the filter"
	@echo "  policy       cue vet + cue export -> policy/policy.json"
	@echo "  policy-check regenerate policy.json and require a clean git diff"
	@echo "  l10n-check   Localizable.xcstrings complete for en source literals; catalog in Xcode key order"
	@echo "  l10n-sort    rewrite Localizable.xcstrings in Xcode's own key order"
	@echo "  JOBS         xcodebuild -jobs (default 4)"

# filter.xcstrings: *.xcstrings stored in Xcode's own key order. Git runs the
# clean filter from the work-tree root, which is this folder.
setup:
	git config filter.xcstrings.clean "swift scripts/xcstrings-canonical.swift --filter"
	git config filter.xcstrings.smudge cat
	@echo "filter.xcstrings -> scripts/xcstrings-canonical.swift --filter (*.xcstrings stored in Xcode's own key order)"

generate:
	xcodegen generate

# Unsigned Debug. A missing stamp is stale, so the first build generates.
# A current project only refreshes Config/Version.xcconfig.
build:
	$(MAKE) debug

debug:
	@if ./scripts/project-generation.sh stale; then xcodegen generate; else ./scripts/project-generation.sh xcconfig; fi
	xcodebuild -project Gate425.xcodeproj -scheme Gate425 -configuration Debug \
	  -destination 'platform=macOS' -jobs $(JOBS) build \
	  CODE_SIGNING_ALLOWED=NO APP_BUNDLE_ID=$(UNSIGNED_APP_ID)

test: generate
	./scripts/test-run.sh test $(UNIT_STALL_MIN) \
	  xcodebuild -project Gate425.xcodeproj -scheme Gate425 -configuration Debug \
	  -destination 'platform=macOS' -jobs $(JOBS) \
	  $(call suite_filter,-only-testing:Gate425Tests) $(TEST_LOCALE) test \
	  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO APP_BUNDLE_ID=$(UNSIGNED_APP_ID)

# CUE -> committed policy/policy.json. cue v0.18.0.
# cue export --outfile refuses to overwrite an existing file.
policy:
	cd policy && cue vet .
	cd policy && cue export . --out json > policy.json

policy-check: policy
	git diff --exit-code -- policy/policy.json

# l10n-check: no Xcode build.
# Fails on a source literal with no catalog key, a stale key, a bad explicit en value,
# or a catalog not in Xcode's own order. Report in .l10n-check.log (gitignored).
L10N_CATALOGS = Resources/Localizable.xcstrings

l10n-check:
	@./scripts/l10n-check.sh
	@swift scripts/xcstrings-canonical.swift --check $(L10N_CATALOGS)

# l10n-sort: rewrite the catalog in the exact order Xcode.app writes it.
l10n-sort:
	@swift scripts/xcstrings-canonical.swift --write $(L10N_CATALOGS)
