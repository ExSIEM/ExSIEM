package main

import "testing"

func TestBaseName(t *testing.T) {
	cases := map[string]string{
		`C:\Windows\System32\cmd.exe`:                      "cmd.exe",
		`\Device\HarddiskVolume2\Windows\explorer.exe`:     "explorer.exe",
		`powershell.exe`:                                   "powershell.exe",
		`/usr/bin/sh`:                                      "sh",
		`C:\Program Files\App\`:                            "App",
		``:                                                 "",
	}
	for in, want := range cases {
		if got := baseName(in); got != want {
			t.Errorf("baseName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestProcExecLine(t *testing.T) {
	l := procExecLine(4242, 700, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		`powershell -enc ZQ==`, "CORP\\alice")
	if l.T != "exec" {
		t.Fatalf("t: got %q want exec", l.T)
	}
	if l.Pid != 4242 || l.Ppid != 700 {
		t.Fatalf("pid/ppid: got %d/%d", l.Pid, l.Ppid)
	}
	if l.Comm != "powershell.exe" {
		t.Fatalf("comm: got %q", l.Comm)
	}
	if l.Args != "powershell -enc ZQ==" {
		t.Fatalf("args: got %q", l.Args)
	}
	if l.User != "CORP\\alice" {
		t.Fatalf("user: got %q", l.User)
	}
}

func TestProcExecLineEmptyCmdlineFallsBackToImage(t *testing.T) {
	l := procExecLine(1, 0, `C:\a\b.exe`, "", "")
	if l.Args != `C:\a\b.exe` {
		t.Fatalf("args fallback: got %q", l.Args)
	}
}

func TestProcExitLine(t *testing.T) {
	l := procExitLine(3777, `C:\Windows\System32\svchost.exe`)
	if l.T != "exit" || l.Pid != 3777 || l.Comm != "svchost.exe" {
		t.Fatalf("exit decode: %+v", l)
	}
}

func TestNetConnectLine(t *testing.T) {
	l := netConnectLine(5555, "nc.exe", "203.0.113.9", 4444)
	if l.T != "connect" {
		t.Fatalf("t: got %q", l.T)
	}
	if l.Raddr != "203.0.113.9" || l.Rport != 4444 {
		t.Fatalf("raddr/rport: got %q/%d", l.Raddr, l.Rport)
	}
	if l.Proto != "tcp" || l.Direction != "outbound" {
		t.Fatalf("proto/dir: got %q/%q", l.Proto, l.Direction)
	}
	if l.Process != "nc.exe" {
		t.Fatalf("process: got %q", l.Process)
	}
}
