# hermEX build & workflow entrypoint.
#
# All build, test, lint and container commands go through this Makefile, do not
# invoke `go` or `docker` directly. Build outputs land in bin/<os>-<arch>/.
#
# Common use:
#   make build                                  # build every command for linux/amd64 and linux/arm64
#   make gate                                   # fmt-check + vet + full test (host Go, MariaDB on 127.0.0.1:8142)
#   make test PKG=./internal/rop                # one package, host Go + MariaDB on 127.0.0.1:8142
#   make test PKG=./internal/rop RUN=TestCopyToSubObjects
#   make test-host PKG=./internal/rop RUN=TestX # host quick feedback (DB tests skip unless DSN is set)
#   make lint PKG=./internal/rop/...            # golangci-lint on the host, not in gate
#   make bench PKG=./internal/rop BENCH=Table   # benchmarks on the host, not in gate
#   make audit-deps                             # dependency advisories, host; monthly and pre-release
#   make version                                # the release and commit a build would carry
#   make release VERSION=0.2.0                  # set the next release number (no commit, no tag)
#   make up / make down                         # runtime container environment lifecycle

COMPOSE := docker compose -f hermex-compose.yml
BIN     := bin
# The only platforms hermEX is built for. Pure Go (no cgo), so both cross-compile
# from any host; a host-architecture binary (darwin on a Mac) is never produced.
PLATFORMS ?= linux/amd64 linux/arm64
CMDS    := mta imap pop3 webmail dav activesync ews mapihttp gateway notify admin fetchmail antispam-bootstrap antispam-rules sieve jmap ldap bench

# Source state stamped into every binary this Makefile builds, and into every
# container image it builds through compose. The images build from a context with
# .git excluded and with VCS stamping off, so without this a deployed binary
# carries no marker of where it came from. The -dirty suffix is not cosmetic: a
# bare sha on a binary built from a modified tree claims a source state that was
# never built. `git status --porcelain` is the test rather than `git diff --quiet`,
# because the latter compares the work tree with the index only and so misses a
# staged change and a new file that is not ignored, both of which the build compiles.
GIT_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
GIT_DIRTY  := $(shell test -z "$$(git status --porcelain 2>/dev/null)" || echo -dirty)
export HERMEX_COMMIT     := $(GIT_COMMIT)$(GIT_DIRTY)
export HERMEX_BUILD_TIME := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

# The release number has one source, the VERSION file; `make release` is how it
# changes. A build is that release only when it runs on the exact commit tagged
# v<VERSION> with a clean tree; every other build reports itself as work toward the
# next one (buildinfo.Display). The Dockerfile reads VERSION from the build context
# itself, so HERMEX_TAGGED is the only part compose has to pass through.
HERMEX_VERSION := $(shell cat VERSION)
export HERMEX_TAGGED := $(if $(GIT_DIRTY),,$(shell git describe --exact-match --tags --match 'v$(HERMEX_VERSION)' HEAD >/dev/null 2>&1 && echo true))
LDFLAGS := -X hermex/internal/buildinfo.SemVer=$(HERMEX_VERSION) -X hermex/internal/buildinfo.Tagged=$(HERMEX_TAGGED) -X hermex/internal/buildinfo.Commit=$(HERMEX_COMMIT) -X hermex/internal/buildinfo.BuildTime=$(HERMEX_BUILD_TIME)

# The identity the mail daemons run as. They must not run as root, and the id has
# to be this user's: the mail data is a bind mount owned on the host, so a fixed
# uid would make it unwritable. The compose file falls back to the image's nonroot
# user when these are unset (a bare `docker compose up`).
export HERMEX_UID := $(shell id -u)
export HERMEX_GID := $(shell id -g)

# Test/lint scope. Override PKG (and optionally RUN) for a subset.
# Set SHARD=1, 2, or 3 to select a pre-balanced package shard.
SHARD ?=
PKG ?= ./internal/... ./cmd/...
SHARD_PKGS = $(if $(SHARD),$(shell scripts/ci-shard.sh $(SHARD)),$(PKG))
RUN ?=
RUNFLAG := $(if $(RUN),-run '$(RUN)',)
TEST_TAGS ?= fastcrypt
TEST_TAG_FLAG := $(if $(TEST_TAGS),-tags '$(TEST_TAGS)',)
HERMEX_TEST_MYSQL_DSN ?= root:hermexstack@tcp(127.0.0.1:8142)/hermex_test?charset=utf8mb4

# Benchmark scope. BENCH is a regexp over benchmark names; the default runs every
# benchmark in PKG.
BENCH ?= .

.PHONY: all build spa package test test-host test-race bench vet fmt fmt-check gate gate-host go-version lint lint-ci lint-gocyclo lint-modernize modernize require-golangci-lint require-gocyclo audit-deps audit-go audit-go-floor audit-gosec audit-npm require-govulncheck require-gosec tidy up down ps logs images rebuild clean help compose-check dump-db dump-mail provision-mailboxes restore-db version release docs-dev docs-build docs-version

all: build

## build: compile every command for $(PLATFORMS) into bin/<os>-<arch>/
build:
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; out=$(BIN)/$$os-$$arch; \
		rm -rf $$out && mkdir -p $$out; \
		echo "  build $$p ($(words $(CMDS)) commands)"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags '-s -w $(LDFLAGS)' -o $$out/ $(addprefix ./cmd/,$(CMDS)) || exit 1; \
	done
	@echo "built $(words $(CMDS)) binaries for $(PLATFORMS) -> $(BIN)/"

## spa: build the webmail SPA bundle into internal/webmail/dist (host node; prebuild runs npm ci)
spa:
	cd internal/webmail && npm run build

## docs-dev: start local Docusaurus documentation dev server
docs-dev:
	cd website && npm start

## docs-build: build static Docusaurus documentation site (EN + TR)
docs-build:
	cd website && npm run build

## docs-version: freeze a versioned snapshot of docs/, e.g. make docs-version VERSION=0.4.5
docs-version:
	@test -n "$(VERSION)" || { echo "set VERSION=x.y.z"; exit 2; }
	cd website && npx docusaurus docs:version "$(VERSION)"

# Release archives: one per platform, each holding a hermex/ directory with the
# binaries named as installed (hermex-<command>; mapihttp is hermex-mapi, as in
# the image), the SPA, install.sh and VERSION, plus one SHA256SUMS the installer
# verifies against. The archive names carry no version, so the installer can
# fetch the newest release from the stable releases/latest/download/<name> URL;
# the version travels inside, in VERSION.
PKG_DIR := $(BIN)/pkg
# BUILD_ID names one build exactly, as buildinfo.Display does: the release number
# for the tagged commit, otherwise the number with -dev+<commit>[-dirty]. The
# installer keys each release directory on it, so two builds of one VERSION
# never share a directory.
BUILD_ID := $(if $(HERMEX_TAGGED),$(HERMEX_VERSION),$(HERMEX_VERSION)-dev+$(HERMEX_COMMIT))
# SCHEMA lists "<db> <version> <min_compatible>" for each migrated database, so
# the installer allows rollbacks across Expand migrations and blocks rollbacks
# across Contract boundaries.
SCHEMA_SETS := directory=internal/directory/migrations relay=internal/relay/migrations/mariadb objects=internal/objectstore/migrations/objects index=internal/objectstore/migrations/index

## package: release archives for linux/amd64 and linux/arm64 + SHA256SUMS into bin/pkg/
package: build spa
	@rm -rf $(PKG_DIR) && mkdir -p $(PKG_DIR)
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; name=hermex-$$os-$$arch; stage=$(PKG_DIR)/$$name/hermex; \
		mkdir -p $$stage/bin && \
		for c in $(CMDS); do \
			dst=hermex-$$c; [ $$c = mapihttp ] && dst=hermex-mapi; \
			cp $(BIN)/$$os-$$arch/$$c $$stage/bin/$$dst || exit 1; \
		done && \
		cp -R internal/webmail/dist $$stage/webmail && \
		cp install.sh VERSION $$stage/ && \
		echo "$(BUILD_ID)" > $$stage/BUILD && \
		for s in $(SCHEMA_SETS); do \
			db=$${s%%=*}; dir=$${s#*=}; \
			awk -v db="$$db" ' \
				BEGIN { ver = 0; min = 0 } \
				FNR == 1 { \
					fname = FILENAME; sub(/^.*\//, "", fname); sub(/_.*/, "", fname); \
					fv = fname + 0; \
					if (fv > ver) { \
						if (ver == 0) { min = fv } \
						ver = fv; \
					} \
				} \
				/^[[:space:]]*--[[:space:]]*migrate:contract[[:space:]]*$$/ { min = fv } \
				/^[[:space:]]*--[[:space:]]*migrate:min_compatible=[0-9]+[[:space:]]*$$/ { \
					line = $$0; sub(/^.*=/, "", line); sub(/[[:space:]]+$$/, "", line); \
					mc = line + 0; \
					if (mc > min) { min = mc } \
				} \
				END { printf "%s %d %d\n", db, ver, min } \
			' $$dir/*.sql || exit 1; \
		done > $$stage/SCHEMA && \
		(cd $(PKG_DIR)/$$name && COPYFILE_DISABLE=1 tar --no-xattrs -czf ../$$name.tar.gz hermex) && \
		rm -rf $(PKG_DIR)/$$name || exit 1; \
	done
	@cd $(PKG_DIR) && shasum -a 256 *.tar.gz > SHA256SUMS && cat SHA256SUMS

## test: canonical gate on the host Go toolchain against MariaDB (override PKG / RUN / HERMEX_TEST_MYSQL_DSN)
test:
	HERMEX_TEST_MYSQL_DSN='$(HERMEX_TEST_MYSQL_DSN)' go test $(TEST_TAG_FLAG) -count=1 $(RUNFLAG) $(PKG)

## test-host: host quick-feedback test run (DB-backed tests skip unless HERMEX_TEST_MYSQL_DSN is set)
test-host:
	go test $(TEST_TAG_FLAG) -count=1 $(RUNFLAG) $(PKG)

## test-race: race-detector test run on the host (same PKG/RUN); needs cgo
test-race:
	CGO_ENABLED=1 HERMEX_TEST_MYSQL_DSN='$(HERMEX_TEST_MYSQL_DSN)' go test $(TEST_TAG_FLAG) -race -count=1 $(RUNFLAG) $(PKG)

## bench: run benchmarks over PKG on the HOST (override BENCH to select them)
# A host target like test-host and lint, and deliberately not part of gate: a
# benchmark reports a number rather than passing or failing. `-run '^$$'` keeps the
# ordinary tests out so the reported time is the benchmark's alone, and -benchmem
# reports the allocation volume, which is what a change to an in-memory snapshot
# moves.
bench:
	go test -run '^$$' -bench '$(BENCH)' -benchmem $(PKG)

## vet: go vet on the host toolchain
vet:
	go vet ./internal/... ./cmd/...

## fmt: gofmt -w over the source tree on the host
fmt:
	gofmt -w internal cmd

## fmt-check: fail when any file needs gofmt on the host. gofmt -l only lists
## and always exits 0, so the gate must check the output is empty itself.
fmt-check:
	@out="$$(gofmt -l internal cmd)"; \
	if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi

## gate: fmt-check + vet + full test, the pre-commit gate
gate: fmt-check vet test

## gate-host: the same three checks on the host toolchain with SHARD support (what CI runs)
# CI passes HERMEX_TEST_MYSQL_DSN from its MariaDB service container and selects
# package shards via SHARD=1|2|3.
gate-host:
	@out="$$(gofmt -l internal cmd)"; \
	if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi
	go vet $(SHARD_PKGS)
	go test $(TEST_TAG_FLAG) -count=1 $(RUNFLAG) $(SHARD_PKGS)

# Match CI-pinned scanner versions in .github/workflows/ci.yml.
GOLANGCI_LINT_VERSION ?= v2.14.0
GOVULNCHECK_VERSION ?= v1.8.0
GOVULNCHECK_FLAGS ?=
GOSEC_FLAGS ?=
MODERNIZE_FLAGS ?=

## go-version: print the active Go toolchain version and the go.mod floor
go-version:
	@go version
	@awk '/^(go|toolchain) /{print "go.mod:", $$0}' go.mod

## lint: golangci-lint over PKG, on the HOST (deliberately not part of gate)
# Lint stays out of `gate` on purpose, since a lint sweep is its own reviewed
# commit rather than a delivery blocker, and .golangci.yml lifts the report caps
# so a run here shows every finding instead of the default 50-per-linter slice.
lint: require-golangci-lint
	golangci-lint run $(PKG)

## lint-ci: run the CI-pinned golangci-lint version over PKG via go run
lint-ci:
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run $(PKG)

## lint-gocyclo: fail when any Go function exceeds cyclomatic complexity 10
lint-gocyclo: require-gocyclo
	gocyclo -over 10 -ignore '(^|/)(vendor|internal/webmail/node_modules|website/node_modules|docker-data)/' .

## lint-modernize: only the modernize analyzer over PKG (same host rules as lint)
# modernize findings are HINT severity and invisible to `go vet`, so a gate-clean
# tree can still carry them; this target is the authoritative list.
lint-modernize: require-golangci-lint
	golangci-lint run --default=none --enable=modernize $(PKG)

## modernize: run the upstream modernize analyzer over PKG via go run
modernize:
	go run golang.org/x/tools/go/analysis/passes/modernize/cmd/modernize@latest $(MODERNIZE_FLAGS) $(PKG)

# Report the missing tool and how to get it, rather than a bare "command not
# found" from the recipe. .golangci.yml declares version: "2", so v2 is required.
require-golangci-lint:
	@command -v golangci-lint >/dev/null || { \
		echo "golangci-lint is not on PATH"; \
		echo "install: go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest"; \
		exit 2; }

require-gocyclo:
	@command -v gocyclo >/dev/null || { \
		echo "gocyclo is not on PATH"; \
		echo "install: go install github.com/fzipp/gocyclo/cmd/gocyclo@latest"; \
		exit 2; }

## audit-deps: check both dependency trees against published advisories (HOST)
# CI runs this on every push to main and every pull request, as a report that
# never fails the build. Nothing else watches this repository, so run it before
# every release too. It is deliberately not part of `gate`, because an advisory
# published overnight is not a reason to block an unrelated commit, and because it
# reaches the network while the gate must not.
#
# Go and npm are both covered: the SPA bundle an operator serves is built from the
# npm tree, so scanning only go.mod would leave the code that runs in a user's
# browser unwatched. govulncheck reports only advisories that reach a symbol this
# code actually calls, so a finding here is a real reachable path, not a version
# match. The two scans are separate prerequisites, so `make -k audit-deps` still
# runs the npm scan when the Go scan reports a finding.
audit-deps: audit-go audit-npm

audit-go: require-govulncheck
	govulncheck $(GOVULNCHECK_FLAGS) $(PKG)

## audit-go-floor: run CI-pinned govulncheck with the go.mod floor toolchain
audit-go-floor:
	@floor="$$(awk '/^go /{print $$2; exit}' go.mod)"; \
	case "$$floor" in *.*.*) ;; *) floor="$$floor.0" ;; esac; \
	bin="go$$floor"; \
	command -v "$$bin" >/dev/null || { \
		echo "$$bin is not on PATH"; \
		echo "install: go install golang.org/dl/$$bin@latest && $$bin download"; \
		exit 2; }; \
	GOTOOLCHAIN=local "$$bin" run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) $(GOVULNCHECK_FLAGS) $(PKG)

## audit-gosec: run gosec static security analysis over PKG
audit-gosec: require-gosec
	gosec -exclude-dir=internal/webmail/node_modules -exclude-dir=website/node_modules -exclude-dir=docker-data $(GOSEC_FLAGS) $(PKG)

audit-npm:
	cd internal/webmail && npm audit

# Report the missing tool and how to get it, matching require-golangci-lint.
require-govulncheck:
	@command -v govulncheck >/dev/null || { \
		echo "govulncheck is not on PATH"; \
		echo "install: go install golang.org/x/vuln/cmd/govulncheck@latest"; \
		exit 2; }

require-gosec:
	@command -v gosec >/dev/null || { \
		echo "gosec is not on PATH"; \
		echo "install: go install github.com/securego/gosec/v2/cmd/gosec@latest"; \
		exit 2; }

## tidy: sync go.mod/go.sum on the host toolchain (uses the shared host module cache)
tidy:
	go mod tidy

## up: start the dev environment (MariaDB + toolchain + mail services)
up:
	$(COMPOSE) up -d --remove-orphans

## down: stop the dev environment
down:
	$(COMPOSE) down --remove-orphans

## ps: list running dev environment containers
ps:
	$(COMPOSE) ps

TAIL ?= 200

## logs: show container logs (optionally SVC=<service> TAIL=200)
logs:
	$(COMPOSE) logs --tail=$(TAIL) $(SVC)

## images: rebuild every service image with the source stamp
# A bare `docker compose build` leaves HERMEX_COMMIT unset, so the binaries in
# those images report "unknown" and a running container cannot say what it was
# built from. This target is the whole-stack counterpart to `rebuild`.
images:
	$(COMPOSE) build mta

## rebuild: rebuild and restart a single service, e.g. make rebuild SVC=webmail
rebuild:
	@test -n "$(SVC)" || { echo "set SVC=<service>"; exit 2; }
	$(COMPOSE) build $(SVC) && $(COMPOSE) up -d --no-deps $(SVC)

## dump-db: write a compressed dump of the whole directory database to docker-data/backup/
# The directory database is the only copy of things the system generates and
# cannot re-derive: every domain's DKIM signing key, every uploaded TLS private
# key, and the accounts, aliases, admin roles and policy around them. It lives on
# one bind mount with no replication, so losing docker-data/db loses all of it.
#
# The DKIM and TLS private keys are stored AES-GCM wrapped once a wrapping secret
# is set (key_secret, else admin_secret, both config.json only), so this dump
# holds only ciphertext for them and CANNOT recover those keys on its own.
# config.json is therefore a required part of the backup: keep it, separately
# from the dump, or the wrapped keys are permanently undecryptable on restore.
# Take a dump before an upgrade, and on a schedule; keep it off this host.
#
# NOTHING in this repository schedules this or copies the result anywhere: the
# output lands beside the live database on the same disk, so it survives a
# clumsy delete and nothing else. An off-host, scheduled copy of
# docker-data/backup, docker-data/mailboxes and config.json (the last kept
# separately, because it holds the key-wrapping secret) is the operator's to build.
#
# The dump is written and compressed in separate steps rather than piped, so a
# failure of either is caught: a pipeline hides the dump's exit status and would
# leave a valid gzip file holding a truncated database. The result is verified
# and only then named, so a file under docker-data/backup is always a complete
# dump rather than something a restore discovers is unusable.
dump-db:
	@mkdir -p docker-data/backup
	@out=docker-data/backup/hermex-$$(date +%Y%m%d-%H%M%S).sql; \
	if [ "$(INCLUDE_LOGS)" = "1" ]; then \
		$(COMPOSE) exec -T db mariadb-dump -uroot -phermexstack \
			--single-transaction --routines --events --databases email > $$out.part || \
			{ rm -f $$out.part; echo "dump failed; nothing written"; exit 1; }; \
	else \
		has_logs="$$($(COMPOSE) exec -T db mariadb -uroot -phermexstack -NBe "SHOW TABLES LIKE 'system_logs'" email || true)"; \
		{ $(COMPOSE) exec -T db mariadb-dump -uroot -phermexstack \
			--single-transaction --routines --events --ignore-table=email.system_logs --databases email && \
		  { [ -z "$$has_logs" ] || $(COMPOSE) exec -T db mariadb-dump -uroot -phermexstack \
			--single-transaction --no-data email system_logs; }; } > $$out.part || \
			{ rm -f $$out.part; echo "dump failed; nothing written"; exit 1; }; \
	fi; \
	gzip $$out.part || { rm -f $$out.part $$out.part.gz; exit 1; }; \
	gzip -t $$out.part.gz || { rm -f $$out.part.gz; echo "the dump did not verify; nothing written"; exit 1; }; \
	mv $$out.part.gz $$out.gz; \
	echo "wrote $$out.gz ($$(wc -c < $$out.gz) bytes, verified)"
	@echo "reminder: back up config.json separately; it holds the key-wrapping secret without which the wrapped DKIM/TLS keys in this dump cannot be decrypted"

## dump-mail: write a consistent copy of every mailbox's mail content to docker-data/backup/
# dump-db covers the accounts and the key material; this covers the mail. Each
# mailbox's two SQLite files are snapshotted inside a read transaction and its
# content files copied, so the dump is safe to take while the services are
# running. The regenerable wire-form cache is deliberately left out.
#
# The result mirrors the live layout, so restoring is copying a directory back
# into place with the mail services stopped, not running an importer. Keep it off
# this host, like the database dump.
dump-mail:
	@mkdir -p docker-data/backup
	@out=/data/backup/mail-$$(date +%Y%m%d-%H%M%S); \
	$(COMPOSE) exec -T admin /usr/local/bin/hermex-admin -config /config/config.json backup-mail all $$out

## provision-mailboxes: create the mailbox of every account that has none on disk
# An account created before account creation built its mailbox has a directory
# row and no mailbox until its first delivery or sign-in. This creates those
# mailboxes once; an existing mailbox is not touched, so it is safe to re-run.
# It runs in the admin service, which mounts the mailbox volume the daemons read;
# a path whose data root is not mounted there is skipped and listed.
provision-mailboxes:
	$(COMPOSE) exec -T admin /usr/local/bin/hermex-admin -config /config/config.json provision-mailboxes

## restore-db: load a dump back, e.g. make restore-db DUMP=docker-data/backup/hermex-....sql.gz
# This REPLACES the current directory: every account, key and policy in the dump
# wins. Stop the mail services first so nothing writes underneath it.
restore-db:
	@test -n "$(DUMP)" || { echo "set DUMP=<path to a .sql.gz from make dump-db>"; exit 2; }
	@test -f "$(DUMP)" || { echo "no such dump: $(DUMP)"; exit 2; }
	gzip -dc "$(DUMP)" | $(COMPOSE) exec -T db mariadb -uroot -phermexstack
	@echo "restored $(DUMP)"

## compose-check: validate the compose file syntax
compose-check:
	$(COMPOSE) config -q

## version: report the release and source state this Makefile would stamp into a build
version:
	@echo "version    $(HERMEX_VERSION)"
	@echo "shown as   $(if $(HERMEX_TAGGED),$(HERMEX_VERSION) ($(HERMEX_COMMIT)),$(HERMEX_VERSION)-dev+$(HERMEX_COMMIT))"
	@echo "commit     $(HERMEX_COMMIT)"
	@echo "build time $(HERMEX_BUILD_TIME)"
	@echo "run as     $(HERMEX_UID):$(HERMEX_GID)"

## release: set the next release number, e.g. make release VERSION=0.2.0
# Writes VERSION and the webmail's package.json/package-lock.json together, since
# a test fails the gate when they disagree, and checks them. It stops before git:
# the changelog, the commit and the v<VERSION> tag are the release process's own
# steps. A new number must be a plain x.y.z above the current one with no tag yet,
# and its patch is a single digit: x.y.9 is followed by x.(y+1).0.
# If a step fails after VERSION was written, `git restore VERSION
# internal/webmail/package.json internal/webmail/package-lock.json` undoes it.
release:
	@echo "$(VERSION)" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.[0-9]$$' || \
		{ echo "set VERSION=x.y.z (a plain release number, no v prefix, patch 0-9)"; exit 2; }
	@cur="$(HERMEX_VERSION)"; \
	if [ "$$cur" = "$(VERSION)" ] || [ "$$(printf '%s\n%s\n' "$$cur" "$(VERSION)" | sort -V | tail -1)" != "$(VERSION)" ]; then \
		echo "VERSION=$(VERSION) is not above the current $$cur"; exit 2; fi
	@! git rev-parse -q --verify "refs/tags/v$(VERSION)" >/dev/null || { echo "tag v$(VERSION) already exists"; exit 2; }
	@printf '%s\n' "$(VERSION)" > VERSION
	cd internal/webmail && npm version "$(VERSION)" --no-git-tag-version --allow-same-version
	$(MAKE) --no-print-directory test-host PKG=./internal/buildinfo RUN=TestVersionFileIsTheOneReleaseNumber
	@echo "release number set to $(VERSION); next: CHANGELOG.md, commit, tag v$(VERSION)"

## clean: remove built binaries
clean:
	rm -rf $(BIN)

## help: list targets
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/^## /  /'
