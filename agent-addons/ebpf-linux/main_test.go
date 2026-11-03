package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// mkComm packs a comm string into the fixed 16-byte field.
func mkComm(s string) [16]byte {
	var c [16]byte
	copy(c[:], s)
	return c
}

func mkArg(b []byte) [256]byte {
	var a [256]byte
	copy(a[:], b)
	return a
}

func TestCstr(t *testing.T) {
	bash := mkComm("bash")
	if got := cstr(bash[:]); got != "bash" {
		t.Fatalf("cstr bash: got %q", got)
	}
	// no NUL terminator → whole slice, trimmed by copy semantics
	full := [16]byte{'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p'}
	if got := cstr(full[:]); got != "abcdefghijklmnop" {
		t.Fatalf("cstr full: got %q", got)
	}
	if got := cstr([]byte{0, 'x'}); got != "" {
		t.Fatalf("cstr leading-nul: got %q", got)
	}
}

func TestDecodeExec(t *testing.T) {
	ev := ktelEvent{
		Kind: ktelExec, Pid: 4242, Uid: 0,
		Comm: mkComm("powershell"),
		Arg:  mkArg([]byte("/usr/bin/pwsh")),
	}
	l, ok := decode(ev)
	if !ok {
		t.Fatal("exec decode returned !ok")
	}
	if l.T != "exec" {
		t.Fatalf("t: got %q want exec", l.T)
	}
	if l.Pid != 4242 {
		t.Fatalf("pid: got %d", l.Pid)
	}
	if l.Comm != "powershell" {
		t.Fatalf("comm: got %q", l.Comm)
	}
	if l.Args != "/usr/bin/pwsh" {
		t.Fatalf("args: got %q", l.Args)
	}
}

func TestDecodeConnectV4(t *testing.T) {
	// 203.0.113.9 = 0xCB 0x00 0x71 0x09
	ev := ktelEvent{
		Kind: ktelConnect, Pid: 5555, Rport: 4444, Family: 4,
		Comm: mkComm("nc"),
		Arg:  mkArg([]byte{203, 0, 113, 9}),
	}
	l, ok := decode(ev)
	if !ok {
		t.Fatal("connect v4 decode returned !ok")
	}
	if l.T != "connect" {
		t.Fatalf("t: got %q", l.T)
	}
	if l.Raddr != "203.0.113.9" {
		t.Fatalf("raddr: got %q want 203.0.113.9", l.Raddr)
	}
	if l.Rport != 4444 {
		t.Fatalf("rport: got %d", l.Rport)
	}
	if l.Proto != "tcp" || l.Direction != "outbound" {
		t.Fatalf("proto/dir: got %q/%q", l.Proto, l.Direction)
	}
	if l.Process != "nc" {
		t.Fatalf("process: got %q", l.Process)
	}
}

func TestDecodeConnectV6(t *testing.T) {
	// ::1 (loopback) = 15 zero bytes then 0x01
	var v6 [16]byte
	v6[15] = 1
	ev := ktelEvent{
		Kind: ktelConnect, Pid: 6, Rport: 443, Family: 6,
		Comm: mkComm("curl"),
		Arg:  mkArg(v6[:]),
	}
	l, ok := decode(ev)
	if !ok {
		t.Fatal("connect v6 decode returned !ok")
	}
	if l.Raddr != "::1" {
		t.Fatalf("raddr v6: got %q want ::1", l.Raddr)
	}
	if l.Rport != 443 {
		t.Fatalf("rport: got %d", l.Rport)
	}
}

func TestDecodeExit(t *testing.T) {
	l, ok := decode(ktelEvent{Kind: ktelExit, Pid: 3777, Comm: mkComm("uniq")})
	if !ok || l.T != "exit" || l.Pid != 3777 || l.Comm != "uniq" {
		t.Fatalf("exit decode: %+v ok=%v", l, ok)
	}
}

func TestDecodePtrace(t *testing.T) {
	// current pid ptracing target pid 999 (target carried in Rport)
	l, ok := decode(ktelEvent{Kind: ktelPtrace, Pid: 42, Rport: 999, Comm: mkComm("gdb")})
	if !ok || l.T != "ptrace" || l.Target != 999 || l.Process != "gdb" {
		t.Fatalf("ptrace decode: %+v ok=%v", l, ok)
	}
}

func TestDecodeSetuid(t *testing.T) {
	// process dropping/gaining uid 0 (new uid carried in Rport)
	l, ok := decode(ktelEvent{Kind: ktelSetuid, Pid: 7, Uid: 1000, Rport: 0, Comm: mkComm("su")})
	if !ok || l.T != "setuid" || l.Newuid == nil || *l.Newuid != 0 || l.Process != "su" {
		t.Fatalf("setuid decode: %+v ok=%v", l, ok)
	}
	// AGT-15: sys_enter_setuid fires before the kernel decides — the line is an
	// attempt with an unobserved result, carrying who asked (olduid) and for
	// what (newuid), and setuid(0) is emitted as newuid 0, not dropped.
	if !l.Attempt || l.Result != "unobserved" || l.Olduid == nil || *l.Olduid != 1000 {
		t.Fatalf("setuid must be labelled an attempt with the caller's uid: %+v", l)
	}
	b, _ := json.Marshal(l)
	if !strings.Contains(string(b), `"newuid":0`) || !strings.Contains(string(b), `"attempt":true`) || !strings.Contains(string(b), `"result":"unobserved"`) {
		t.Fatalf("setuid wire line lost a field: %s", b)
	}
}

func TestDecodeSignal(t *testing.T) {
	// pid 100 (bash) sending SIGKILL(9) to target pid 200 (falcon-sensor)
	target := mkComm("falcon-sensor")
	l, ok := decode(ktelEvent{
		Kind: ktelSignal, Pid: 100, Rport: 200, Family: 9,
		Comm: mkComm("bash"), Arg: mkArg(target[:]),
	})
	if !ok || l.T != "kill" {
		t.Fatalf("signal decode: %+v ok=%v", l, ok)
	}
	if l.Target != 200 || l.Signal != 9 {
		t.Fatalf("signal target/sig: target=%d sig=%d", l.Target, l.Signal)
	}
	if l.TargetComm != "falcon-sensor" {
		t.Fatalf("signal targetcomm: got %q", l.TargetComm)
	}
	if l.Process != "bash" {
		t.Fatalf("signal process: got %q", l.Process)
	}
}

func TestDecodeUnknownKind(t *testing.T) {
	if _, ok := decode(ktelEvent{Kind: 99}); ok {
		t.Fatal("unknown kind should return !ok")
	}
}

func TestDecodeConnectBadFamily(t *testing.T) {
	// family 0 → no ip → dropped
	if _, ok := decode(ktelEvent{Kind: ktelConnect, Family: 0}); ok {
		t.Fatal("connect with no family should be dropped")
	}
}
