//go:build windows

// Windows ETW real-time consumer. Subscribes to the kernel process + network
// providers and re-emits normalized events on the KTEL NDJSON contract that the
// agent's exsiem-ktelemetry.js consumer already ingests (identical to the Linux
// eBPF sidecar's output). Requires Administrator — kernel ETW providers need
// elevation. Read-only observation; no injection, no blocking.
//
// AGPL-3.0-only.
package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/0xrawsec/golang-etw/etw"
)

// Kernel provider GUIDs (passed explicitly so we don't depend on the system
// provider-name registry being reachable).
const (
	// Microsoft-Windows-Kernel-Process
	guidKernelProcess = "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"
	// Microsoft-Windows-Kernel-Network
	guidKernelNetwork = "{7DD42A49-5329-4832-8DFD-43D979153A88}"

	// Kernel-Process keywords: WINEVENT_KEYWORD_PROCESS.
	kwProcess = 0x10
	// Kernel-Network keywords: IPv4 (0x10) | IPv6 (0x20).
	kwNetwork = 0x30

	sessionName = "ExSIEM-KTel-ETW"
)

// Event IDs we care about.
const (
	evProcessStart = 1  // Kernel-Process ProcessStart
	evProcessStop  = 2  // Kernel-Process ProcessStop
	evTcpConnectV4 = 12 // Kernel-Network TcpIp connection attempt (IPv4)
	evTcpConnectV6 = 28 // Kernel-Network TcpIp connection attempt (IPv6)
)

// getStr returns the first present string property among candidate keys.
func getStr(e *etw.Event, keys ...string) string {
	for _, k := range keys {
		if v, ok := e.GetPropertyString(k); ok && v != "" {
			return v
		}
	}
	return ""
}

// getU32 leniently parses an unsigned int property (ETW may render as decimal,
// hex, or a quoted string) among candidate keys.
func getU32(e *etw.Event, keys ...string) uint32 {
	for _, k := range keys {
		if v, ok := e.GetPropertyString(k); ok && v != "" {
			s := strings.TrimSpace(v)
			if n, err := strconv.ParseUint(s, 0, 64); err == nil {
				return uint32(n)
			}
		}
	}
	return 0
}

func probeETW() error {
	// Starting a real-time session is the only honest capability probe: it needs
	// elevation and a working ETW subsystem. Start then immediately stop.
	s := etw.NewRealTimeSession(sessionName + "-probe")
	p := etw.Provider{GUID: guidKernelProcess, EnableLevel: 0xff, MatchAnyKeyword: kwProcess}
	if err := s.EnableProvider(p); err != nil {
		s.Stop()
		return fmt.Errorf("ETW EnableProvider failed (need Administrator?): %w", err)
	}
	s.Stop()
	fmt.Fprintln(os.Stderr, "[exsiem-ktel-etw] ETW supported: real-time session started OK")
	return nil
}

func startETW(w *bufio.Writer) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	session := etw.NewRealTimeSession(sessionName)

	// Best-effort per-provider enable — mirror the Linux sidecar: one provider
	// failing (e.g. a locked-down host) must not disable the other.
	var enabled, skipped []string
	enable := func(label, guid string, kw uint64, ids ...uint16) {
		p := etw.Provider{GUID: guid, EnableLevel: 0xff, MatchAnyKeyword: kw, Filter: ids}
		if err := session.EnableProvider(p); err != nil {
			skipped = append(skipped, fmt.Sprintf("%s(%v)", label, err))
			return
		}
		enabled = append(enabled, label)
	}
	enable("kernel-process", guidKernelProcess, kwProcess, evProcessStart, evProcessStop)
	enable("kernel-network", guidKernelNetwork, kwNetwork, evTcpConnectV4, evTcpConnectV6)
	if len(enabled) == 0 {
		session.Stop()
		return fmt.Errorf("no ETW providers could be enabled (need Administrator): %v", skipped)
	}
	if len(skipped) > 0 {
		fmt.Fprintf(os.Stderr, "[exsiem-ktel-etw] some providers unavailable (continuing): %v\n", skipped)
	}
	defer session.Stop()

	consumer := etw.NewRealTimeConsumer(ctx).FromSessions(session)
	defer consumer.Stop()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; cancel() }()

	if err := consumer.Start(); err != nil {
		return fmt.Errorf("start ETW consumer: %w", err)
	}
	fmt.Fprintf(os.Stderr, "[exsiem-ktel-etw] enabled %v — streaming kernel events\n", enabled)

	for e := range consumer.Events {
		if l, ok := decodeEvent(e); ok {
			emit(w, l)
		}
	}
	return consumer.Err()
}

// decodeEvent maps a parsed ETW event to a KTEL line via the portable builders in
// ktel.go. Returns ok=false for events we don't translate.
func decodeEvent(e *etw.Event) (ktelLine, bool) {
	guid := strings.ToUpper(e.System.Provider.Guid)
	id := e.System.EventID

	switch {
	case strings.Contains(guid, "22FB2CD6"): // Kernel-Process
		switch id {
		case evProcessStart:
			pid := getU32(e, "ProcessID", "ProcessId")
			ppid := getU32(e, "ParentProcessID", "ParentProcessId")
			image := getStr(e, "ImageName", "ImageFileName")
			cmdline := getStr(e, "CommandLine")
			return procExecLine(pid, ppid, image, cmdline, ""), true
		case evProcessStop:
			pid := getU32(e, "ProcessID", "ProcessId")
			image := getStr(e, "ImageName", "ImageFileName")
			return procExitLine(pid, image), true
		}
	case strings.Contains(guid, "7DD42A49"): // Kernel-Network
		switch id {
		case evTcpConnectV4, evTcpConnectV6:
			pid := getU32(e, "PID", "ProcessId", "ProcessID")
			daddr := getStr(e, "daddr", "DestinationAddress", "Daddr")
			dport := getU32(e, "dport", "DestinationPort", "Dport")
			if daddr == "" {
				return ktelLine{}, false
			}
			return netConnectLine(pid, "", daddr, uint16(dport)), true
		}
	}
	return ktelLine{}, false
}
