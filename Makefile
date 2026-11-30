BINARY  := reeve
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
# The release key's line (REEVE_RELEASE_KEY in CI); a dev build pins none.
RELEASE_KEY ?=
LDFLAGS := -s -w -X main.version=$(VERSION) -X github.com/EdwardShen125/reeve/internal/upgrade.ReleaseKey=$(RELEASE_KEY)
export CGO_ENABLED := 0

# The release (make release) signs with the owner's key: REEVE_RELEASE_KEY is
# the public key's line (default: the second line of REEVE_PUBKEY_FILE), the
# line the binaries pin; MINISIG_KEY is the private key minisign signs with,
# which never enters the repository or Go. The bare version, the way the
# archives and the manifest spell it.
REEVE_RELEASE_KEY ?=
REEVE_PUBKEY_FILE ?= $(HOME)/.minisign/reeve-release.pub
MINISIG_KEY ?= $(HOME)/.minisign/reeve-release.key
GORELEASER ?= goreleaser
release_key = $(if $(REEVE_RELEASE_KEY),$(REEVE_RELEASE_KEY),$(shell sed -n 2p $(REEVE_PUBKEY_FILE) 2>/dev/null))
release_version = $(patsubst v%,%,$(VERSION))
# On a tag: what git describe --exact-match names, else empty.
VERSION_TAG = $(shell git describe --exact-match --tags HEAD 2>/dev/null)

.PHONY: build test race vet lint fmt tidy cross clean smoke manifest release release-check release-build release-manifest release-sign release-publish release-snapshot

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/reeve

test:
	go test ./...

race:
	CGO_ENABLED=1 go test -race ./...

vet:
	go vet ./...

lint:
	golangci-lint run

fmt:
	golangci-lint fmt

tidy:
	go mod tidy

# Every OS the daemon must run on, built from wherever you are.
cross:
	GOOS=windows GOARCH=amd64 go build -o /dev/null ./cmd/reeve
	GOOS=linux   GOARCH=amd64 go build -o /dev/null ./cmd/reeve
	GOOS=darwin  GOARCH=arm64 go build -o /dev/null ./cmd/reeve

# M6: a snapshot build and its release manifest. GoReleaser stamps the binaries
# with the version the archives are named after; release-manifest reads it back,
# hashes the archives, writes dist/manifest.json and prints the minisign command
# that signs it. Signing is the owner's step with the release key: the private
# key never enters Go.
.PHONY: manifest
manifest:
	goreleaser release --snapshot --skip=publish --clean
	go run ./cmd/reeve release-manifest --dir dist

# The release, one command on a tag with the owner's key (the check step
# names what is missing): the six targets built and archived by goreleaser,
# which also pushes the Homebrew cask and the Scoop manifest (the GitHub
# release itself is disabled in .goreleaser.yaml: the OSS edition has no
# `publish` command, and `goreleaser release` cannot upload a file made from
# the archives it is still building), the manifest over the archives, its
# minisign signature, then `gh release create` with the archives,
# checksums.txt, manifest.json, manifest.json.minisig and both install
# scripts (an existing release of the tag gets its assets replaced). The
# token is the environment's GITHUB_TOKEN or `gh auth token`'s, exported to
# the two steps that need it and never spelled into a command line.
# RELEASE_NOTES, when set, is the release notes file; else GitHub's own.
REEVE_REPO := EdwardShen125/reeve
RELEASE_NOTES ?=
release_assets = dist/reeve_$(release_version)_darwin_amd64.tar.gz dist/reeve_$(release_version)_darwin_arm64.tar.gz dist/reeve_$(release_version)_linux_amd64.tar.gz dist/reeve_$(release_version)_linux_arm64.tar.gz dist/reeve_$(release_version)_windows_amd64.zip dist/reeve_$(release_version)_windows_arm64.zip dist/checksums.txt dist/manifest.json dist/manifest.json.minisig scripts/install.sh scripts/install.ps1

release: release-check release-build release-manifest release-sign release-publish

release-check:
	@test -n "$(VERSION_TAG)" || { echo "release: HEAD is not a tag (git describe --exact-match --tags HEAD); tag first: git tag -a vX.Y.Z -m 'reeve X.Y.Z'"; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "release: the tree is dirty; commit or stash first (goreleaser refuses a dirty tree)"; exit 1; }
	@git ls-remote --exit-code --tags origin "refs/tags/$(VERSION_TAG)" >/dev/null 2>&1 || { echo "release: $(VERSION_TAG) is not on origin (or origin is unreachable); git push origin $(VERSION_TAG) first"; exit 1; }
	@test -n "$(release_key)" || { echo "release: REEVE_RELEASE_KEY (the public key's line) is empty and $(REEVE_PUBKEY_FILE) has no second line"; exit 1; }
	@test -f "$(MINISIG_KEY)" || { echo "release: MINISIG_KEY=$(MINISIG_KEY) not found (the private key: minisign -G -W -p reeve-release.pub -s reeve-release.key under ~/.minisign)"; exit 1; }
	@command -v minisign >/dev/null 2>&1 || { echo "release: minisign is not installed (brew install minisign)"; exit 1; }
	@command -v $(GORELEASER) >/dev/null 2>&1 || { echo "release: goreleaser is not installed (brew install goreleaser)"; exit 1; }
	@command -v gh >/dev/null 2>&1 || { echo "release: gh is not installed (brew install gh)"; exit 1; }
	@echo "release: $(VERSION_TAG) → $(release_version), key $(release_key)"

release-build: export GITHUB_TOKEN ?= $(shell gh auth token 2>/dev/null)
release-build:
	@test -n "$$GITHUB_TOKEN" || { echo "release: GITHUB_TOKEN is not set and \`gh auth token\` gave none (the cask and the Scoop manifest are pushed in this step); run gh auth login"; exit 1; }
	REEVE_RELEASE_KEY="$(release_key)" $(GORELEASER) release --clean

release-manifest:
	go run ./cmd/reeve release-manifest --dir dist --version $(release_version)

release-sign:
	minisign -S -m dist/manifest.json -x dist/manifest.json.minisig -s $(MINISIG_KEY) -t "reeve $(release_version)"
	minisign -Vm dist/manifest.json -P '$(release_key)'

release-publish: export GITHUB_TOKEN ?= $(shell gh auth token 2>/dev/null)
release-publish:
	@test -n "$$GITHUB_TOKEN" || { echo "release: GITHUB_TOKEN is not set and \`gh auth token\` gave none; run gh auth login"; exit 1; }
	@for f in $(release_assets); do test -f "$$f" || { echo "release: $$f is missing from the build"; exit 1; }; done
	@if gh release view "$(VERSION_TAG)" --repo $(REEVE_REPO) >/dev/null 2>&1; then \
		echo "release: $(VERSION_TAG) already has a release; replacing its assets"; \
		gh release upload "$(VERSION_TAG)" --clobber --repo $(REEVE_REPO) $(release_assets); \
	else \
		notes=--generate-notes; \
		if [ -n "$(RELEASE_NOTES)" ]; then notes="--notes-file $(RELEASE_NOTES)"; fi; \
		gh release create "$(VERSION_TAG)" --verify-tag --title "reeve $(release_version)" $$notes --repo $(REEVE_REPO) $(release_assets); \
	fi
	@echo "release: https://github.com/$(REEVE_REPO)/releases/tag/$(VERSION_TAG)"

# A snapshot for the install scripts' test: the six targets and an unsigned
# manifest (SNAPSHOT_URL_BASE names where the archives are served from, for
# install.sh's REEVE_MANIFEST_URL; nothing is published and no key is needed).
release-snapshot:
	$(GORELEASER) release --snapshot --clean --skip=publish
	go run ./cmd/reeve release-manifest --dir dist $(if $(SNAPSHOT_URL_BASE),--url-base $(SNAPSHOT_URL_BASE))

# M0 done-when: hello over loopback returns the principal.
smoke: build
	@H=$$(mktemp -d /tmp/reeve-smoke.XXXXXX); \
	mkdir -p -m 700 $$H/config; \
	printf 'policy:\n  repos: { allow: [home://] }\n  commands: { allow: ["go version*"] }\n' > $$H/config/reeve.yaml; \
	./$(BINARY) serve --home $$H --listen 127.0.0.1:4747 & \
	trap 'kill %1 2>/dev/null; rm -rf "$$H"' EXIT; \
	for i in $$(seq 1 50); do test -S $$H/run/control.sock && break; sleep 0.2; done; \
	./$(BINARY) hello --home $$H | tee hello.json; \
	grep -q '"owner": true' hello.json && grep -q '"source": "control"' hello.json; \
	curl -sS http://127.0.0.1:4747/v1/card | grep -q '"trimmed":true'; \
	./$(BINARY) exec --home $$H --cwd home:// --timeout-sec 60 -- go version < /dev/null | tee $$H/exec.txt; \
	grep -q 'go version go' $$H/exec.txt && grep -q 'exit 0' $$H/exec.txt; \
	./$(BINARY) audit verify --home $$H | grep -q 'chain intact'; \
	echo "SMOKE OK"

clean:
	rm -f $(BINARY) hello.json
