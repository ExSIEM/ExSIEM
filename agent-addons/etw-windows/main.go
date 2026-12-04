// ExSIEM Windows ETW telemetry sidecar (OPTIONAL ADD-ON).
//
// The Windows counterpart to the Linux eBPF sidecar. A standalone native helper
// the ExSIEM Node.js agent (exsiem-ktelemetry.js) spawns; it reads the sidecar's
// stdout as the KTEL NDJSON contract — one JSON kernel event per line. The agent
// core stays pure-JS and zero-dependency; this add-on is opt-in, off by default,
// and the agent runs fully without it.
//
// It subscribes to Windows kernel ETW providers (Microsoft-Windows-Kernel-Process
// for process start/stop, Microsoft-Windows-Kernel-Network for outbound TCP
// connects) via a real-time trace session, and re-emits the normalized events on
// the SAME wire contract the Linux eBPF sidecar uses. Requires Administrator (ETW
// kernel providers need elevation). If ETW can't start it exits non-zero with an
// honest reason so the agent degrades gracefully to userland polling.
//
// The ETW code is Windows-only (etw_windows.go, //go:build windows); the KTEL
// mapping (ktel.go) and this driver are portable, so `go test` verifies the
// mapping on any OS and `GOOS=windows go build` verifies the ETW path compiles.
//
// AGPL-3.0-only.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
)

const version = "0.1.0"

func run() error {
	synth := flag.Bool("synthetic", false, "emit sample events without attaching ETW (pipeline self-test)")
	probe := flag.Bool("probe", false, "probe ETW support and exit (0=ok, non-zero=unsupported)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("exsiem-ktel-etw %s\n", version)
		return nil
	}

	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()

	if *synth {
		fmt.Fprintln(os.Stderr, "[exsiem-ktel-etw] synthetic mode — emitting sample events (no ETW attach)")
		synthetic(w)
		return nil
	}

	if *probe {
		return probeETW()
	}

	return startETW(w)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "[exsiem-ktel-etw] FATAL: %v\n", err)
		os.Exit(1)
	}
}
