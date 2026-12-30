.DEFAULT_GOAL := help
export RUSTFLAGS ?= -D warnings

IMAGE ?= nos:local
NOS_OS_CACHE ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)
# Line-coverage floor for `make coverage` (and CI, which runs it) — 90%
# since #131 (measured 91.7%); raise it as tests land, never lower it.
COVERAGE_MIN ?= 90

.PHONY: help musl mbx-stats cargo e2e-bin ci-image prune-merged toolchain-check build fmt fmt-fix clippy clippy-fix fix test test-plain \
        deny audit sast miri coverage mutants fuzz-smoke fuzz-check check ci tools docker-build \
        e2e-preflight e2e-soak e2e-soak-parallel docs-fix yang-check claude-md-size docs-links stale-phrases no-arbitrary

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN{FS=":.*## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

# Local == CI (#180): every Rust target runs on the toolchain CI pins. PIN is
# rust-toolchain.toml's channel (must equal ci.yml's RUST_TOOLCHAIN), MIRI_TOOLCHAIN is
# ci.yml's dated nightly. If the local rustc already is PIN (rustup reads the file), RUN
# is empty and cargo runs natively, as on CI. Otherwise RUN runs it in the nos-ci image
# (tools/ci/Dockerfile, built by `make ci-image`), with its own target dir and cargo
# home under target/ so it never mixes with the host toolchain's build.
PIN := $(shell sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
MIRI_TOOLCHAIN := $(shell sed -n 's/^ *MIRI_TOOLCHAIN: *"\(.*\)"/\1/p' .github/workflows/ci.yml)
# tools/ci/Dockerfile's hash is in the tag, so editing it (mold, a tool) rebuilds the image (#1989).
MBX_VERSION := $(shell sed -n 1p tools/ci/mbx-version.txt)
MBX_SHA256 := $(shell sed -n 2p tools/ci/mbx-version.txt)
CI_IMAGE := nos-ci:$(PIN)-$(MIRI_TOOLCHAIN)-$(shell cat tools/ci/Dockerfile tools/ci/mbx-version.txt | sha256sum | cut -c1-8)
# mbx (#1992) caches every rustc/cc call in one store shared by all worktrees. MBX=0 bypasses it
# (also what Miri, mutants and fuzz-smoke always do: their own wrappers/flags). MBX_DIR holds the
# store and each worktree's target dir on ONE mount, so restores hardlink or clone, never copy.
MBX ?= 1
MBX_DIR ?= $(HOME)/.cache/nos-mbx
MBX_TARGET := $(MBX_DIR)/target/$(notdir $(CURDIR))
export MBX_GC_MAX_TOTAL_SIZE ?= 80GiB
ifeq ($(MBX),0)
export MBX_DISABLE := 1
endif
ifeq ($(shell rustc --version 2>/dev/null | awk '{print $$2}'),$(PIN))
RUN :=
else
RUN := docker run --rm --user $(shell id -u):$(shell id -g) -v $(CURDIR):/src -v $(MBX_DIR):$(MBX_DIR) -w /src \
	-e RUSTFLAGS -e MIRIFLAGS -e UPDATE_OPENAPI_SNAPSHOT -e UPDATE_YANG_SNAPSHOT -e UPDATE_DOCS_SNAPSHOT -e CARGO_TERM_COLOR -e CARGO_BUILD_JOBS \
	-e MBX_DISABLE -e MBX_VERIFY -e MBX_GC_MAX_TOTAL_SIZE -e MBX_CACHE_DIR=$(MBX_DIR)/store -e MBX_SHIMS_DIR=/src/target/ci-home/shims \
	-e HOME=/src/target/ci-home -e CARGO_HOME=/src/target/ci-cargo -e CARGO_TARGET_DIR=$(MBX_TARGET) \
	$(CI_IMAGE)
# SELinux hosts (Fedora) deny a container a bind-mounted ~/.cache dir; label just these dirs (not
# recursively: new files inherit it, `:z` would relabel the whole store on every run). A no-op elsewhere.
$(shell mkdir -p $(MBX_DIR)/store $(MBX_DIR)/target && chcon -t container_file_t $(MBX_DIR) $(MBX_DIR)/store $(MBX_DIR)/target 2>/dev/null; mkdir -p $(MBX_TARGET))
endif
# The cached front end: `mbx build|clippy|nextest run|llvm-cov|...` is cargo through mbx. Native
# without mbx installed (or MBX=0), plain cargo.
CARGO := $(if $(or $(RUN),$(shell command -v mbx 2>/dev/null)),$(if $(filter 0,$(MBX)),cargo,mbx),cargo)

cargo: toolchain-check ## Run cargo on CI's toolchain: make cargo ARGS='test -p nos-cli' (agents: use this, not bare cargo)
	$(RUN) $(CARGO) $(ARGS)

mbx-stats: toolchain-check ## Show the mbx store's hit/size stats and the disk it lives on
	$(RUN) mbx cache stats
	df -h $(MBX_DIR)

e2e-bin: toolchain-check ## Build nos-e2e on CI's toolchain and print the binary's path (it runs on the host: it needs host docker)
	@$(RUN) $(CARGO) build -q -p nos-e2e
	@echo "$(if $(RUN),$(MBX_TARGET),$(or $(CARGO_TARGET_DIR),$(CURDIR)/target))/debug/nos-e2e"

ci-image: ## Build the nos-ci toolchain image if this host needs it and it is missing
	@[ -z "$(RUN)" ] || docker image inspect $(CI_IMAGE) >/dev/null 2>&1 || \
	  docker build --build-arg RUST_TOOLCHAIN=$(PIN) --build-arg MIRI_TOOLCHAIN=$(MIRI_TOOLCHAIN) \
		  --build-arg MBX_VERSION=$(MBX_VERSION) --build-arg MBX_SHA256=$(MBX_SHA256) \
	    -t $(CI_IMAGE) tools/ci

# Test-only flags/env of the daemons (#1214): absent from a release build; the e2e image, the
# system test and `make test` build with them. The list lives in tools/ci/dev-features.txt
# (CI's e2e image build reads it too): one entry per crate that has the feature.
DEV_FEATURES ?= $(shell cat tools/ci/dev-features.txt)

toolchain-check: ci-image ## Fail unless rust-toolchain.toml == ci.yml's RUST_TOOLCHAIN; say where cargo runs
	@ci=$$(sed -n 's/^ *RUST_TOOLCHAIN: *"\(.*\)"/\1/p' .github/workflows/ci.yml); \
	[ "$(PIN)" = "$$ci" ] || { echo "rust-toolchain.toml ($(PIN)) != ci.yml RUST_TOOLCHAIN ($$ci)"; exit 1; }; \
	ref=$$(cat packaging/nos-os.ref); \
	bad=$$(sed -n 's|^ *uses: nos-n2o/nos-os/.github/workflows/images.yml@\(.*\)$$|\1|p; s|^ *nos_os_ref: *\(.*\)$$|\1|p' .github/workflows/verify-e2e.yml | grep -vx "$$ref"); \
	[ -z "$$bad" ] || { echo "verify-e2e.yml pins nos-os $$bad != packaging/nos-os.ref ($$ref)"; exit 1; }; \
	sbom=$(NOS_OS_CACHE)/nos-os-sbom-$$ref.json; mkdir -p $(NOS_OS_CACHE); \
	[ -s "$$sbom" ] || { curl -fsS --max-time 20 -o "$$sbom.part" "https://raw.githubusercontent.com/nos-n2o/nos-os/$$ref/sbom/rust.cdx.json" 2>/dev/null && mv "$$sbom.part" "$$sbom"; } || echo "toolchain-check: nos-os sbom/rust.cdx.json not fetched, rustc comparison skipped" >&2; \
	if [ -s "$$sbom" ]; then nr=$$(jq -r '[.components[]|select(.name=="rustc")|.version]|last' "$$sbom"); \
	  [ "$(PIN)" = "$$nr" ] || { echo "rust-toolchain.toml ($(PIN)) != the rustc nos-os builds at $$ref ($$nr)"; exit 1; }; fi; \
	mf=$$(sed -n 's/^FROM rust:\([0-9.]*\)-.*/\1/p' tools/ci/Dockerfile.musl); \
	[ "$(PIN)" = "$$mf" ] || { echo "rust-toolchain.toml ($(PIN)) != tools/ci/Dockerfile.musl image tag ($$mf)"; exit 1; }; \
	for f in ci verify-e2e; do bad=$$(sed -n 's/^ *toolchain: *\([0-9][0-9.]*\)\( .*\)\{0,1\}$$/\1/p' .github/workflows/$$f.yml | grep -vx "$(PIN)"); \
	  [ -z "$$bad" ] || { echo "$$f.yml has a literal toolchain $$bad != $(PIN)"; exit 1; }; done; \
	echo "toolchain: $(PIN) ($(if $(RUN),docker $(CI_IMAGE),native))"

build: toolchain-check ## Build the whole workspace
	$(RUN) $(CARGO) build --workspace

fmt: toolchain-check ## Check formatting (matches CI)
	$(RUN) cargo fmt --all -- --check

fmt-fix: toolchain-check ## Apply formatting
	$(RUN) cargo fmt --all

clippy: toolchain-check ## Lint the whole workspace, warnings deny (matches CI)
	$(RUN) $(CARGO) clippy --workspace --all-targets
	$(RUN) $(CARGO) clippy --workspace --all-targets --features $(DEV_FEATURES)

clippy-fix: toolchain-check ## Apply clippy's auto-fixable suggestions, then re-check
	$(RUN) $(CARGO) clippy --fix --workspace --all-targets --allow-dirty --allow-staged
	$(MAKE) clippy

fix: fmt-fix clippy-fix ## Autofix everything that has an autofix (fmt + clippy --fix)

test: toolchain-check ## Run tests via nextest (matches CI)
	$(RUN) $(CARGO) nextest run --workspace
	# A release nos-provision refuses the dev flags: the stub feature without dev-args (#2011).
	$(RUN) $(CARGO) nextest run -p nos-provision --features stub -E 'test(dev_flags_are_rejected_in_release)'
	$(RUN) $(CARGO) nextest run --workspace --features $(DEV_FEATURES)

test-plain: toolchain-check ## Run tests via plain `cargo test` (no extra tool needed)
	$(RUN) $(CARGO) test --workspace
	$(RUN) $(CARGO) test --workspace --features $(DEV_FEATURES)

deny: toolchain-check ## Check license/ban/source policy (matches CI)
	$(RUN) cargo deny check

audit: toolchain-check ## Check for known security advisories (matches CI)
	$(RUN) cargo audit

sast: ## Static analysis with semgrep's p/rust ruleset (matches CI; needs docker)
	docker run --rm -v "$(CURDIR):/src" semgrep/semgrep semgrep scan --config p/rust --exclude target --error --metrics=off /src

miri: toolchain-check ## Run miri UB checks on the pure-logic crates on ci.yml's MIRI_TOOLCHAIN (slow, matches CI)
	RUSTFLAGS="-D warnings -A deprecated" MIRIFLAGS="-Zmiri-disable-isolation" $(RUN) cargo +$(MIRI_TOOLCHAIN) miri test -p nos-rpl -p nos-ospf-common -p nos-proto

coverage: toolchain-check ## Collect test coverage as lcov.info, failing under COVERAGE_MIN% lines (matches CI)
	$(RUN) $(CARGO) llvm-cov --workspace --features $(DEV_FEATURES) --ignore-filename-regex '/tools/e2e/|/tools/route-stub/|/driver/linux\.rs$$|/driver/route_channel\.rs$$|/l2-socket/|/radv-socket/|/(ospf(v3)?|radv)/src/socket\.rs$$|/bfd/src/socket\.rs$$|/nexthop/src/socket\.rs$$|/ssh/src/caps\.rs$$|/ntp/src/clock\.rs$$|/probe-socket/|/probe/src/socket\.rs$$|/relay/src/hub\.rs$$|/qos/src/linux\.rs$$|/macsec-netlink/src/socket\.rs$$|/macsec/src/link\.rs$$|/stamp/src/socket\.rs$$|\{out_dir\}' \
		--fail-under-lines $(COVERAGE_MIN) --lcov --output-path lcov.info

MUTANTS_JOBS ?= 2
MUTANTS_MEM ?= 20G
MUTANTS_TMPDIR ?= $(HOME)/.cache/nos-mutants
MUTANTS_ARGS ?=
MUTANTS_CARGO ?= cargo +$(MIRI_TOOLCHAIN)
MUTANTS_SCOPE ?= $(shell command -v systemd-run >/dev/null 2>&1 && echo systemd-run --user --scope -q -p MemoryMax=$(MUTANTS_MEM))

mutants: ## Run mutation testing, memory-capped (needs rustup and the dated MIRI_TOOLCHAIN; MUTANTS_JOBS/MUTANTS_MEM/MUTANTS_ARGS; CI shards it on schedule)
	@command -v cargo-mutants >/dev/null 2>&1 || { echo "cargo-mutants not found — run 'make tools'"; exit 1; }
	@# A shared CARGO_TARGET_DIR with -j2 gives false MISSED: unset it so each job copy (under TMPDIR, ~20 GB) builds its own.
	@# systemd-run is the whole-run backstop; the per-test cap is .config/nextest.toml (run-wrapper).
	@mkdir -p $(MUTANTS_TMPDIR)
	env -u CARGO_TARGET_DIR TMPDIR=$(MUTANTS_TMPDIR) $(MUTANTS_SCOPE) $(MUTANTS_CARGO) mutants --workspace -j $(MUTANTS_JOBS) $(MUTANTS_ARGS); rc=$$?; \
	[ $$rc -eq 0 ] || [ $$rc -eq 2 ] || [ $$rc -eq 3 ] || exit $$rc  # 2 = missed, 3 = timeout: report only (#362)

FUZZ_SECS ?= 60
FUZZ_RSS_MB ?= 2048
FUZZ_CARGO ?= cargo +$(MIRI_TOOLCHAIN)
FUZZ_TARGETS ?= stamp_packet bgp_codec orf_refresh ospfv3_lsa ospfv3_packet ospf_packet evpn_nlris bgp_ls_nlri rtr_codec lldp_packet isis_packet radv_packet vrrp_packet lacp_packet bfd_packet stp_bpdu radius_packet tacacs_packet cli_parser cli_format

fuzz-check: toolchain-check ## Compile the fuzz crate (PR-time guard, stable ok; #1931)
	$(RUN) $(CARGO) check --manifest-path fuzz/Cargo.toml --all-targets

fuzz-smoke: ## Fuzz every wire decoder FUZZ_SECS (default 60) each (needs nightly + cargo-fuzz; nightly CI job, not part of check)
	@command -v cargo-fuzz >/dev/null 2>&1 || { echo "cargo-fuzz not found — run 'make tools'"; exit 1; }
	cd fuzz && host=$$($(FUZZ_CARGO) -vV | sed -n 's/^host: //p') && for t in $(FUZZ_TARGETS); do RUSTFLAGS="--cap-lints allow" $(FUZZ_CARGO) fuzz run --target $$host $$t -- -max_total_time=$(FUZZ_SECS) -rss_limit_mb=$(FUZZ_RSS_MB) || exit 1; done

docs-fix: toolchain-check ## Regenerate docs/openapi.json, docs/yang/nos-config.yang and docs/generated/
	UPDATE_OPENAPI_SNAPSHOT=1 $(RUN) $(CARGO) test -p nos-rest --test it openapi_snapshot
	UPDATE_YANG_SNAPSHOT=1 $(RUN) $(CARGO) test -p nos-config --test it yang_snapshot::docs_yang_snapshot
	UPDATE_DOCS_SNAPSHOT=1 $(RUN) $(CARGO) test -p nos-config --test it _table_is_current

yang-check: ## Validate docs/yang/nos-config.yang + default instance with yanglint (skips if absent; REQUIRE_YANG=1 fails)
	YANG_RUN='$(RUN)' tools/ci/yang-check.sh

ci-scripts-test: ## Shell tests for tools/ci scripts (coverage-compare.sh, prune-merged.sh, gh-plan-comment.sh, e2e-watchdog.sh, e2e-alert.sh, changelog-check.sh, check-md-links.py, check-stale-phrases.sh)
	tools/ci/coverage-compare-test.sh
	tools/ci/prune-merged-test.sh
	tools/ci/e2e-lab-test.sh
	tools/ci/e2e-soak-area-test.sh
	tools/ci/e2e-phase-times-test.sh
	tools/ci/e2e-affected-test.sh
	tools/ci/gh-plan-comment.test.sh
	tools/ci/e2e-watchdog-test.sh
	tools/ci/e2e-alert-test.sh
	tools/ci/check-md-links-test.sh
	tools/ci/check-stale-phrases-test.sh
	tools/ci/check-limit-issues-test.sh
	tools/ci/changelog-check-test.sh
	tools/ci/cc-link-test.sh
	tools/ci/apt-install-test.sh

prune-merged: ## Remove worktrees/target dirs of merged work + docker cache; dry run unless APPLY=1 (#1051)
	tools/ci/prune-merged.sh

claude-md-size: ## Fail when a CLAUDE.md exceeds its ceiling in tools/ci/claude-md-budget.txt
	tools/ci/check-claude-md.sh

docs-links: ## Fail on a broken Markdown link, anchor or orphan docs page (#1715)
	python3 -I tools/ci/check-md-links.py

stale-phrases: ## Fail on a 'not yet'-style status sentence in docs unless tools/ci/stale-phrases-allow.txt allows it (#1714)
	tools/ci/check-stale-phrases.sh

no-arbitrary: ## Fail when the fuzz-only `arbitrary` crate is in the workspace build graph (#1216)
	tools/ci/no-arbitrary.sh

check: claude-md-size docs-links stale-phrases no-arbitrary ci-scripts-test yang-check build fmt clippy test ## Fast local check: build + fmt + clippy + test (run before pushing)

ci: check deny audit ## Everything check does, plus deny/audit (skips slow nightly-only miri/mutants)

tools: ## Install optional cargo subcommands used by deny/audit/coverage/mutants/test targets
	cargo install --locked cargo-nextest cargo-deny cargo-audit cargo-llvm-cov cargo-mutants cargo-fuzz

# The dev image is nos-os', not built here (#2012): the build image is the published one and the
# NOS source is this checkout. The nos-os checkout (at packaging/nos-os.ref) and the outputs live
# under the cache dir, `out` per worktree. IMAGE keeps its meaning (nos:issue-<N>).
NOS_OS_REF = $(shell cat packaging/nos-os.ref)
NOS_OS_DIR ?= $(NOS_OS_CACHE)/nos-os-$(NOS_OS_REF)
NOS_OS_OUT ?= $(NOS_OS_CACHE)/nos-os-out/$(notdir $(CURDIR))

docker-build: ## Build the dev image (nos-os' dev container of this checkout, musl as shipped) as $(IMAGE); the first run clones nos-os and pulls its build image (~350 MiB)
	@[ -d "$(NOS_OS_DIR)" ] || { git clone -q https://github.com/nos-n2o/nos-os "$(NOS_OS_DIR).tmp" && git -C "$(NOS_OS_DIR).tmp" checkout -q $(NOS_OS_REF) && mv "$(NOS_OS_DIR).tmp" "$(NOS_OS_DIR)"; }
	cd $(NOS_OS_DIR) && cargo build --release -q && target/release/nos-build pull
	cd $(NOS_OS_DIR) && target/release/nos-build nos --dev --out $(NOS_OS_OUT) --src $(CURDIR)
	cd $(NOS_OS_DIR) && target/release/nos-build container --dev --out $(NOS_OS_OUT)
	docker load -i $(NOS_OS_OUT)/container-dev/nos-container.tar
	docker tag nos-os:dev $(IMAGE)

# The musl, shared-object build (#2009), as `packaging/manifest.json`'s `build.musl`
# says (watchdog/tests/it/image_manifest.rs checks these lines against it).
MUSL_PROFILE := release-shared
MUSL_RUSTFLAGS := -C target-feature=-crt-static -C prefer-dynamic
MUSL_ENV := AWS_LC_SYS_STATIC=0
MUSL_FEATURES_FILE := tools/ci/shared-features.txt
MUSL_EXCLUDE := nos-nss nos-e2e
MUSL_IMAGE = nos-musl:$(shell cat tools/ci/Dockerfile.musl | sha256sum | cut -c1-8)
MUSL_TARGET ?= $(CURDIR)/target/musl
MUSL_RUN = docker run --rm --security-opt label=disable -v $(CURDIR):/src:ro -w /src

musl: ## Build the musl shared-object release, check it and prove nos-nscd with getent (#2009, #2010; needs docker)
	docker build -t $(MUSL_IMAGE) -f tools/ci/Dockerfile.musl tools/ci
	mkdir -p $(MUSL_TARGET)
	$(MUSL_RUN) -v $(MUSL_TARGET):/build --user $(shell id -u):$(shell id -g) -e CARGO_BUILD_JOBS \
		-e HOME=/build/home -e CARGO_HOME=/build/cargo -e CARGO_TARGET_DIR=/build/target \
		$(addprefix -e ,$(MUSL_ENV)) -e RUSTFLAGS="$(MUSL_RUSTFLAGS) -D warnings" $(MUSL_IMAGE) \
		cargo build --locked --profile $(MUSL_PROFILE) --workspace $(addprefix --exclude ,$(MUSL_EXCLUDE)) \
		--features "$$(cat $(MUSL_FEATURES_FILE)),$$(tr ',' '\n' < tools/ci/dev-features.txt | grep '/stub$$' | paste -sd, -)"
	$(MUSL_RUN) -v $(MUSL_TARGET):/build:ro $(MUSL_IMAGE) tools/ci/musl-check.sh /build/target/$(MUSL_PROFILE)

e2e-preflight: ## Kernel-module + image-capability checks nos-e2e needs (same script CI runs)
	IMAGE=$(IMAGE) tools/ci/e2e-preflight.sh

e2e-soak-parallel: ## Soak every shard of an area in parallel, one lab slot each: make e2e-soak-parallel AREA=ospf N=10
	AREA="$(AREA)" N="$(N)" tools/ci/e2e-soak-area.sh

e2e-soak: ## Run one nos-e2e group N times under the lab lock, pinned to 2 cores per lab (NOS_E2E_CPUSET= opts out): make e2e-soak GROUP=base N=10
	GROUP="$(GROUP)" N="$(N)" tools/ci/e2e-soak.sh
