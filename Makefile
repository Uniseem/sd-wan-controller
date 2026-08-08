GO ?= go
BIN := bin
# Pure Go throughout (sqlite, wireguard, netlink), so cross-building is just an
# environment change -- no toolchain, no cgo.
GOFLAGS := CGO_ENABLED=0

.PHONY: build test unit lab e2e clean fmt

build:
	$(GOFLAGS) $(GO) build -o $(BIN)/sdwan-control ./cmd/sdwan-control
	$(GOFLAGS) $(GO) build -o $(BIN)/sdwan-agent   ./cmd/sdwan-agent
	$(GOFLAGS) $(GO) build -o $(BIN)/netlab        ./cmd/netlab

# The full suite: unit tests, the data-plane mechanism testbed, and the
# end-to-end run against the real binaries. All of it runs unprivileged.
test: unit lab e2e

unit:
	$(GO) vet ./...
	$(GO) test ./...

lab: build
	bash testbed/lab.sh

e2e: build
	bash testbed/e2e.sh

fmt:
	gofmt -w ./cmd ./internal ./testbed

clean:
	rm -rf $(BIN)

# Cross-build for the architectures the installer serves.
.PHONY: release
release:
	for arch in amd64 arm64; do \
	  GOOS=linux GOARCH=$$arch $(GOFLAGS) $(GO) build -o $(BIN)/sdwan-control-linux-$$arch ./cmd/sdwan-control; \
	  GOOS=linux GOARCH=$$arch $(GOFLAGS) $(GO) build -o $(BIN)/sdwan-agent-linux-$$arch   ./cmd/sdwan-agent; \
	done
