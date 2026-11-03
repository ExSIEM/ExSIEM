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
	if m := spec.Maps["events"]; m == nil || m.Type != ebpf.RingBuf {
		t.Fatalf("the object carries no ring buffer named events: %+v", spec.Maps["events"])
	}
}
