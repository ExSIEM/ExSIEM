# ExSIEM Windows ETW telemetry sidecar (optional add-on).
#
# The binary targets Windows; build it from any OS via cross-compilation. The
# portable KTEL mapping is unit-tested on the build host.
BIN := exsiem-ktel-etw.exe

.PHONY: all build test vet verify probe clean

all: build

build: ## cross-compile the Windows binary (from any OS)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BIN) .

test: ## run the portable KTEL-mapping unit tests (no ETW / no Windows needed)
	go test ./...

vet: ## vet the Windows build (compile-checks etw_windows.go)
	GOOS=windows GOARCH=amd64 go vet ./...

verify: build test vet ## what CI runs on a clean checkout

clean:
	rm -f $(BIN) exsiem-ktel-etw
