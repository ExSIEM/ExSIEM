//go:build !windows

// Non-Windows stub. ETW is a Windows-only facility; on any other OS the sidecar
// builds and runs but the ETW paths return an honest "unsupported" error so the
// agent degrades to polling. The portable KTEL mapping (ktel.go) still builds and
// is unit-tested here, and `--synthetic` still works for pipeline self-tests.
//
// AGPL-3.0-only.
package main

import (
	"bufio"
	"fmt"
	"runtime"
)

func startETW(_ *bufio.Writer) error {
	return fmt.Errorf("ETW telemetry is only available on Windows (running on %s); use the Linux eBPF add-on instead", runtime.GOOS)
}

func probeETW() error {
	return fmt.Errorf("ETW unsupported on %s (Windows only)", runtime.GOOS)
}
