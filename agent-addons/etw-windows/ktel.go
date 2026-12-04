// Portable KTEL mapping for the Windows ETW sidecar.
//
// This file is OS-independent on purpose: the ETW field-extraction lives in
// etw_windows.go, but the event → KTEL NDJSON mapping is pure Go that builds and
// unit-tests on any platform (so the mapping is verified even where ETW can't
// run). It emits the SAME KTEL wire contract the Linux eBPF sidecar does, which
// the agent's exsiem-ktelemetry.js consumer already ingests.
//
// AGPL-3.0-only.
package main

import (
	"bufio"
	"encoding/json"
	"strings"
	"time"
)

// ktelLine is the KTEL NDJSON line — identical contract to the Linux sidecar so
// the agent consumer needs no Windows-specific handling.
type ktelLine struct {
	T         string `json:"t"`
	Ts        int64  `json:"ts"`
	Pid       int    `json:"pid,omitempty"`
	Ppid      int    `json:"ppid,omitempty"`
	Comm      string `json:"comm,omitempty"`
	Exe       string `json:"exe,omitempty"`
	Args      string `json:"args,omitempty"`
	User      string `json:"user,omitempty"`
	Process   string `json:"process,omitempty"`
	Raddr     string `json:"raddr,omitempty"`
	Rport     int    `json:"rport,omitempty"`
	Proto     string `json:"proto,omitempty"`
	Direction string `json:"direction,omitempty"`
	Source    string `json:"source,omitempty"`
}

// baseName returns the final path component of a Windows or NT path, matching the
// `comm` short-name convention the Linux sidecar uses (kernel task comm). Handles
// both `\` and `/`, and the `\Device\HarddiskVolumeN\...` NT prefix ETW emits.
func baseName(p string) string {
	if p == "" {
		return ""
	}
	p = strings.TrimRight(p, `\/`)
	if i := strings.LastIndexAny(p, `\/`); i >= 0 && i+1 < len(p) {
		return p[i+1:]
	}
	return p
}

// procExecLine maps an ETW Kernel-Process "ProcessStart" to a KTEL exec event —
// the same shape sched_process_exec produces on Linux, so it feeds the identical
// pre-detection path (lineage, cmdline rules).
func procExecLine(pid, ppid uint32, image, cmdline, user string) ktelLine {
	comm := baseName(image)
	args := cmdline
	if args == "" {
		args = image
	}
	return ktelLine{
		T: "exec", Pid: int(pid), Ppid: int(ppid),
		Comm: comm, Exe: image, Args: args, User: user,
	}
}

// procExitLine maps an ETW Kernel-Process "ProcessStop" to a KTEL exit event.
func procExitLine(pid uint32, image string) ktelLine {
	return ktelLine{T: "exit", Pid: int(pid), Comm: baseName(image)}
}

// netConnectLine maps an ETW Kernel-Network outbound TCP connect to a KTEL
// connect event (daddr/dport already host-readable from ETW).
func netConnectLine(pid uint32, comm, raddr string, rport uint16) ktelLine {
	return ktelLine{
		T: "connect", Pid: int(pid), Comm: comm, Process: comm,
		Raddr: raddr, Rport: int(rport), Proto: "tcp", Direction: "outbound",
	}
}

// emit stamps ts + source and writes one NDJSON line. Kept portable so the
// synthetic self-test path is identical to the real ETW path.
func emit(w *bufio.Writer, l ktelLine) {
	l.Ts = time.Now().UnixMilli()
	l.Source = "etw"
	b, err := json.Marshal(l)
	if err != nil {
		return
	}
	w.Write(b)
	w.WriteByte('\n')
	w.Flush()
}

// synthetic emits sample events so the agent-integration pipeline can be
// exercised on hosts where ETW can't attach (non-Windows, or no admin). Real ETW
// events use the identical output path.
func synthetic(w *bufio.Writer) {
	emit(w, procExecLine(4242, 700, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		`powershell -enc ZQBjAGgAbwA=`, "CORP\\alice"))
	emit(w, netConnectLine(4242, "powershell.exe", "203.0.113.9", 4444))
	emit(w, procExitLine(4242, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`))
}
