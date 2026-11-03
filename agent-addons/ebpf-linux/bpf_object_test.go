package main

// ExSIEM — release regression test.

import (
	"bytes"
	"os"
	"regexp"
	"testing"

	"github.com/cilium/ebpf"
)

// The embedded object is a real BPF ELF carrying every program main.go
// attaches and the ring buffer it drains. Parsing it needs no kernel, so a
// build that embedded a stale, empty or foreign object fails here rather than
// at `--probe` on a customer host.
func TestEmbeddedBPFObjectCarriesEveryAttachedProgram(t *testing.T) {
	if len(bpfObject) == 0 {
		t.Fatal("bpfObject is empty: build it with `make bpf` (or `go generate ./...`)")
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObject))
	if err != nil {
		t.Fatalf("embedded BPF object does not parse: %v", err)
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	names := regexp.MustCompile(`attach\("([a-z_]+)", "([a-z]+)", "([a-z_]+)"\)`).FindAllStringSubmatch(string(src), -1)
	if len(names) < 6 {
		t.Fatalf("expected the six attach() calls in main.go, found %d", len(names))
	}
	for _, m := range names {
		p := spec.Programs[m[1]]
		if p == nil {
			t.Errorf("main.go attaches %s to %s:%s but the embedded object has no such program", m[1], m[2], m[3])
			continue
		}
		if p.Type != ebpf.TracePoint {
			t.Errorf("%s is %v, want a tracepoint program", m[1], p.Type)
		}
	}
	// AGT-15: the setuid family is attached as enter/exit PAIRS (attachPair),
	// each half a tracepoint program in the syscalls section it is named for,
	// sharing the per-thread pending map; the entry-only ktel_setuid stays as
	// the fallback for hosts without the exit tracepoints.
	for _, sc := range []string{"setuid", "setreuid", "setresuid"} {
		for _, half := range []string{"enter", "exit"} {
			name := "ktel_" + sc + "_" + half
			p := spec.Programs[name]
			if p == nil || p.Type != ebpf.TracePoint || p.SectionName != "tracepoint/syscalls/sys_"+half+"_"+sc {
				t.Errorf("%s: want a tracepoint program in tracepoint/syscalls/sys_%s_%s, got %+v", name, half, sc, p)
			}
		}
		if !regexp.MustCompile(`"setuid", "setreuid", "setresuid"`).Match(src) {
			t.Errorf("main.go no longer attaches the setuid enter/exit pairs")
		}
	}
	if m := spec.Maps["setuid_pending"]; m == nil || m.Type != ebpf.LRUHash || m.KeySize != 8 {
		t.Fatalf("the object carries no per-thread (u64-keyed LRU) setuid_pending map: %+v", spec.Maps["setuid_pending"])
	}
	if m := spec.Maps["events"]; m == nil || m.Type != ebpf.RingBuf {
		t.Fatalf("the object carries no ring buffer named events: %+v", spec.Maps["events"])
	}
}
