# ExSIEM Linux eBPF telemetry sidecar — build.
#
# Requires: clang (BPF target), Go 1.25.0+ (see go.mod), and libbpf headers (bpf_helpers.h).
#   Debian/Ubuntu: apt-get install -y clang libbpf-dev golang
#   RHEL/Fedora:   dnf install -y clang libbpf-devel golang
#
#   make            → compile the BPF object, then build the static-ish Go binary
#   make bpf        → compile just bpf/exsiem_ktel.bpf.o (embedded via go:embed;
#                     `go generate ./...` runs this rule too)
#   make test       → run the Go unit tests (pure decode logic; no kernel needed).
#                     Builds the BPF object first: main.go go:embed's it, so a
#                     clean checkout cannot even compile the test binary without it.
#   make verify     → what CI runs on a clean checkout: bpf + binary + tests
#   make probe      → build then probe eBPF support on this host (0 = supported)
#   make clean

BINARY   := exsiem-ktel-ebpf
BPF_SRC  := bpf/exsiem_ktel.bpf.c
BPF_OBJ  := bpf/exsiem_ktel.bpf.o
CLANG    ?= clang
# The BPF target architecture follows GOARCH for a cross-build (GOARCH=arm64
# make), else the host's.
ARCH     := $(if $(GOARCH),$(subst amd64,x86,$(GOARCH)),$(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/'))
CFLAGS   := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -I/usr/include -I/usr/include/$(shell uname -m)-linux-gnu

.PHONY: all bpf test verify probe clean

all: $(BINARY)

$(BPF_OBJ): $(BPF_SRC)
	$(CLANG) $(CFLAGS) -c $< -o $@

bpf: $(BPF_OBJ)

$(BINARY): $(BPF_OBJ) main.go go.mod
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BINARY) .

test: $(BPF_OBJ)
	go test ./...

verify: $(BPF_OBJ) $(BINARY) test

probe: $(BINARY)
	./$(BINARY) --probe

clean:
	rm -f $(BINARY) $(BPF_OBJ)
