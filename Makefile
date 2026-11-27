BINARY  := reeve
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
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

# M0 done-when: hello over loopback returns the principal.
smoke: build
	@REEVE_HOME=$$(mktemp -d) ./$(BINARY) serve --listen 127.0.0.1:4747 & \
	trap 'kill %1 2>/dev/null' EXIT; \
	for i in $$(seq 1 50); do curl -sf http://127.0.0.1:4747/.well-known/reeve.json >/dev/null && break; sleep 0.2; done; \
	./$(BINARY) hello | tee hello.json; \
	grep -q '"subject": *"local"' hello.json && echo "SMOKE OK"

clean:
	rm -f $(BINARY) hello.json
