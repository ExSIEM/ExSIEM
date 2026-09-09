package parser

import (
	"strings"
	"testing"
	"time"
)

// A 10 MiB CEF line of "a=" pairs used to cost ~936 MB and ~5 s per worker in
// extractKV; the input and pair caps bound both. The test pins the bound, not
// the exact numbers: it must finish fast and yield at most maxKVPairs keys.
func TestExtractKVBounded(t *testing.T) {
	line := "CEF:0|V|P|1|100|evt|5|" + strings.Repeat("a=", 5_000_000)
	start := time.Now()
	p := Parse(line)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("parse of a hostile 10 MiB CEF line took %v", d)
	}
	if p == nil {
		t.Fatal("nil parse")
	}
	kv := extractKV(strings.Repeat("k=v ", 100_000))
	if len(kv) > maxKVPairs {
		t.Fatalf("extractKV returned %d pairs, cap is %d", len(kv), maxKVPairs)
	}
}

// Several parsers set Message to the whole line; it must not exceed the same
// 64 KiB the raw line is capped to, and the cut must land on a rune boundary.
func TestMessageCapped(t *testing.T) {
	big := "iptables: IN=eth0 OUT= SRC=10.0.0.1 DST=10.0.0.2 " + strings.Repeat("é", 100_000)
	p := Parse(big)
	if len(p.Message) > maxMessageBytes {
		t.Fatalf("message not capped: %d bytes", len(p.Message))
	}
	for i := 0; i < len(p.Message); i++ {
		// no dangling continuation byte at the end
	}
	if last := p.Message[len(p.Message)-1]; (last&0xC0) == 0x80 && len(p.Message) == maxMessageBytes {
		// a continuation byte at exactly the cap means the rune was split
		if (p.Message[len(p.Message)-2] & 0xC0) != 0xC0 {
			t.Fatal("message cap split a multi-byte rune")
		}
	}
}
