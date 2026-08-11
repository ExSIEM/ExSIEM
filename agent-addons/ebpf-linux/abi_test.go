package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// The kernel writes a `struct ktel_event` into the ring buffer and userspace
// decodes it with binary.Read(rec.RawSample, LittleEndian, &ktelEvent). That is
// a raw ABI contract: the Go struct's byte layout MUST equal the C struct's,
// field for field, or every kernel event is silently misread — pid reads uid's
// bytes, the remote IP shifts, the port comes from the wrong offset — while the
// existing decode tests keep passing, because they build a ktelEvent in Go and
// never cross the wire.
//
// bpf/exsiem_ktel.bpf.c:
//   __u32 kind, pid, uid, rport, family;  // 5 * 4 = 20 bytes, offsets 0,4,8,12,16
//   __u8  comm[16];                        // offset 20
//   __u8  arg[256];                        // offset 36
//                                          // total 292 bytes
const cStructSize = 5*4 + 16 + 256

// TestABISizeMatchesC pins the total wire size. A field added/removed/retyped on
// either side of the mirror trips this before it can misalign a live decode.
func TestABISizeMatchesC(t *testing.T) {
	got := binary.Size(ktelEvent{})
	if got != cStructSize {
		t.Fatalf("ktelEvent wire size = %d, C struct ktel_event = %d — the Go mirror has drifted from bpf/exsiem_ktel.bpf.c",
			got, cStructSize)
	}
	if got != 292 {
		t.Fatalf("expected 292-byte event, got %d", got)
	}
}

// TestWireDecodeConnectV4 exercises the REAL path: a hand-built little-endian
// byte buffer laid out exactly as the kernel writes it, run through the same
// binary.Read the ring-buffer loop uses, then decode(). This catches an
// offset/endianness error that the struct-literal decode tests cannot.
func TestWireDecodeConnectV4(t *testing.T) {
	raw := make([]byte, cStructSize)
	binary.LittleEndian.PutUint32(raw[0:], ktelConnect) // kind
	binary.LittleEndian.PutUint32(raw[4:], 1234)        // pid
	binary.LittleEndian.PutUint32(raw[8:], 0)           // uid (root)
	binary.LittleEndian.PutUint32(raw[12:], 443)        // rport (host order, as the tracepoint ntohs's it)
	binary.LittleEndian.PutUint32(raw[16:], 4)          // family
	copy(raw[20:36], []byte("curl\x00"))                // comm[16]
	// arg[] carries the remote address as raw network-order bytes; 8.8.8.8.
	copy(raw[36:40], []byte{8, 8, 8, 8})

	var ev ktelEvent
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
		t.Fatalf("binary.Read: %v", err)
	}
	// Fields must have landed at the right offsets.
	if ev.Kind != ktelConnect || ev.Pid != 1234 || ev.Rport != 443 || ev.Family != 4 {
		t.Fatalf("wire fields misaligned: %+v", ev)
	}
	l, ok := decode(ev)
	if !ok {
		t.Fatal("connect decode returned !ok after wire read")
	}
	if l.Raddr != "8.8.8.8" {
		t.Fatalf("raddr: got %q want 8.8.8.8 — arg[] offset or IP parse is wrong", l.Raddr)
	}
	if l.Rport != 443 {
		t.Fatalf("rport: got %d want 443", l.Rport)
	}
	if l.Comm != "curl" {
		t.Fatalf("comm: got %q want curl — comm[] offset is wrong", l.Comm)
	}
}

// TestWireDecodeExecFilename proves the 256-byte arg[] tail survives the wire
// read intact — a size mismatch there truncates every exec filename.
func TestWireDecodeExecFilename(t *testing.T) {
	raw := make([]byte, cStructSize)
	binary.LittleEndian.PutUint32(raw[0:], ktelExec)
	binary.LittleEndian.PutUint32(raw[4:], 9001)
	copy(raw[20:36], []byte("bash\x00"))
	copy(raw[36:], []byte("/usr/bin/curl\x00"))

	var ev ktelEvent
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
		t.Fatalf("binary.Read: %v", err)
	}
	l, ok := decode(ev)
	if !ok || l.Args != "/usr/bin/curl" {
		t.Fatalf("exec filename from arg[]: got %q want /usr/bin/curl (ok=%v)", l.Args, ok)
	}
}
