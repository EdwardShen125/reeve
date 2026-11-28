BINARY  := reeve
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
# The release key's line (REEVE_RELEASE_KEY in CI); a dev build pins none.
RELEASE_KEY ?=
LDFLAGS := -s -w -X main.version=$(VERSION) -X github.com/EdwardShen125/reeve/internal/upgrade.ReleaseKey=$(RELEASE_KEY)
export CGO_ENABLED := 0

.PHONY: build test race vet lint fmt tidy cross clean smoke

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
