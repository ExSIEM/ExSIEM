package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"syscall"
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

// AGT-15: with the sys_exit_* probes attached the sidecar reports the
// kernel's verdict, not an attempt. These events are built the way
// report_setuid() in the BPF object writes them: family = (s32) syscall
// return, arg = u32 sc, ruid, euid, suid, uid-after.
func mkSetuidResult(sc, olduid, asked uint32, ret int32, ruid, euid, suid, after uint32) ktelEvent {
	var a [256]byte
	for i, v := range []uint32{sc, ruid, euid, suid, after} {
		binary.LittleEndian.PutUint32(a[i*4:], v)
	}
	return ktelEvent{Kind: ktelSetuidResult, Pid: 7, Uid: olduid, Rport: asked, Family: uint32(ret), Comm: mkComm("su"), Arg: a}
}

func TestDecodeSetuidResultGranted(t *testing.T) {
	l, ok := decode(mkSetuidResult(1, 0, 1000, 0, 1000, 1000, 1000, 1000))
	if !ok || l.T != "setuid" || l.Syscall != "setuid" || l.Result != "success" || l.Attempt || l.Errno != nil {
		t.Fatalf("granted setuid must read as a completed change: %+v ok=%v", l, ok)
	}
	if *l.Newuid != 1000 || *l.Olduid != 0 || l.Uidafter == nil || *l.Uidafter != 1000 {
		t.Fatalf("granted setuid uids: %+v", l)
	}
}

func TestDecodeSetuidResultRefused(t *testing.T) {
	l, ok := decode(mkSetuidResult(1, 65534, 0, -1, 0, 0, 0, 65534))
	if !ok || l.Result != "failed" || l.Attempt || l.Errno == nil || *l.Errno != 1 || l.ErrnoName != "EPERM" {
		t.Fatalf("an EPERM'd setuid(0) must read as refused with errno 1: %+v ok=%v", l, ok)
	}
	if *l.Newuid != 0 || *l.Uidafter != 65534 {
		t.Fatalf("refused setuid uids: %+v", l)
	}
	b, _ := json.Marshal(l)
	for _, want := range []string{`"result":"failed"`, `"errno":1`, `"newuid":0`, `"syscall":"setuid"`, `"uidafter":65534`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("refused setuid wire line lacks %s: %s", want, b)
		}
	}
	if strings.Contains(string(b), `"attempt"`) {
		t.Fatalf("a result line is not an attempt: %s", b)
	}
}

func TestDecodeSetresuidResult(t *testing.T) {
	// setresuid(-1, 0, -1) refused: the effective uid asked for is 0.
	l, ok := decode(mkSetuidResult(2, 65534, 0, -1, 0xffffffff, 0, 0xffffffff, 65534))
	if !ok || l.Syscall != "setresuid" || l.Result != "failed" || *l.Newuid != 0 {
		t.Fatalf("setresuid decode: %+v ok=%v", l, ok)
	}
	if l.Reqruid == nil || *l.Reqruid != -1 || *l.Reqeuid != 0 || l.Reqsuid == nil || *l.Reqsuid != -1 {
		t.Fatalf("setresuid requested ids: %+v", l)
	}
	// setreuid(0, -1): euid unchanged, so newuid falls back to the ruid asked for.
	l, ok = decode(mkSetuidResult(3, 0, 0xffffffff, 0, 0, 0xffffffff, 0xffffffff, 0))
	if !ok || l.Syscall != "setreuid" || l.Result != "success" || *l.Newuid != 0 || l.Reqsuid != nil {
		t.Fatalf("setreuid decode: %+v ok=%v", l, ok)
	}
	// An unknown syscall id is dropped, never rendered with a guessed name.
	if _, ok := decode(mkSetuidResult(9, 0, 0, 0, 0, 0, 0, 0)); ok {
		t.Fatal("unknown setuid-family syscall id must be dropped")
	}
}

// --probe must not call a host supported when nothing attached: it used to
// answer after loading programs and maps, before any tracepoint was tried.
func TestProbeAnswersAfterAttachment(t *testing.T) {
	if err := attachVerdict(nil, []string{"sched:sched_process_exec(permission denied)"}); err == nil {
		t.Fatal("no tracepoint attached, yet the verdict is success")
	} else if !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("the verdict does not carry the attach error: %v", err)
	}
	if err := attachVerdict([]string{"sched:sched_process_exec"}, nil); err != nil {
		t.Fatalf("one attached tracepoint is support: %v", err)
	}
	got := probeSummary([]string{"sched:sched_process_exec"}, []string{"syscalls:sys_enter_ptrace(no such file)"})
	for _, want := range []string{"1 probe(s) attached", "sched:sched_process_exec", "not available on this host", "sys_enter_ptrace"} {
		if !strings.Contains(got, want) {
			t.Fatalf("probe summary lacks %q: %s", want, got)
		}
	}
}

// A load refused with EINVAL by a root process was explained as "needs kernel
// >= 5.8 and CAP_BPF". The hint now follows the error.
func TestLoadFailureHintFollowsTheError(t *testing.T) {
	cases := []struct {
		err  error
		want string
		not  string
	}{
		{fmt.Errorf("program ktel_ptrace: load program: %w", syscall.EINVAL), "not a permissions answer", "grant CAP_BPF"},
		{fmt.Errorf("map events: %w", syscall.EPERM), "CAP_BPF and CAP_PERFMON", "not a permissions answer"},
		{fmt.Errorf("bpf: %w", syscall.ENOSYS), "CONFIG_BPF_SYSCALL", ""},
		{fmt.Errorf("something else"), ">= 5.8", ""},
	}
	for _, c := range cases {
		got := loadFailureHint(c.err)
		if !strings.Contains(got, c.want) || (c.not != "" && strings.Contains(got, c.not)) {
			t.Errorf("loadFailureHint(%v) = %q; want it to contain %q and not %q", c.err, got, c.want, c.not)
		}
	}
}
