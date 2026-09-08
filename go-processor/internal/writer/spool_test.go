package writer

import (
	"errors"
	"os"
	"testing"
)

// A batch that exhausts its retries is spooled, not dropped, and a later replay
// inserts it once the insert function succeeds again.
func TestSpoolAndReplay(t *testing.T) {
	dir := t.TempDir()
	w := &BatchWriter{spoolDir: dir, spoolMaxB: 1 << 20}
	failing := errors.New("clickhouse down")
	w.insertFn = func(rows []LogRow) error { return failing }

	rows := []LogRow{{ID: "a", TenantID: "t"}, {ID: "b", TenantID: "t"}}
	if !w.spill(rows, failing) {
		t.Fatal("spill refused with an empty spool")
	}
	if got := w.spooled.Load(); got != 2 {
		t.Fatalf("spooled=%d want 2", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("expected 1 spool file, got %d", len(entries))
	}

	// Still down: replay makes no progress and keeps the file.
	if n := w.replaySpool(); n != 0 {
		t.Fatalf("replayed %d rows while insert still fails", n)
	}
	entries, _ = os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("spool file removed on a failed replay")
	}

	// Recovered: replay inserts and removes the file.
	var got int
	w.insertFn = func(rows []LogRow) error { got += len(rows); return nil }
	if n := w.replaySpool(); n != 2 {
		t.Fatalf("replayed %d rows, want 2", n)
	}
	if got != 2 || w.spoolReplay.Load() != 2 || w.inserted.Load() != 2 {
		t.Fatalf("replay accounting: got=%d replayed=%d inserted=%d", got, w.spoolReplay.Load(), w.inserted.Load())
	}
	entries, _ = os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("spool file not removed after replay")
	}
}

// The disk cap is honoured: past it a batch is dropped and counted as such.
func TestSpoolCap(t *testing.T) {
	dir := t.TempDir()
	w := &BatchWriter{spoolDir: dir, spoolMaxB: 64}
	rows := []LogRow{{ID: "a", TenantID: "t", Message: "0123456789012345678901234567890123456789"}}
	if w.spill(rows, errors.New("x")) {
		t.Fatal("spill exceeded the cap")
	}
	if w.spoolDrops.Load() != 1 {
		t.Fatalf("spool_dropped=%d want 1", w.spoolDrops.Load())
	}
}

func TestDSNSecure(t *testing.T) {
	if !dsnSecure("clickhouse://h:9440/db?secure=true") || dsnSecure("clickhouse://h:9000/db") {
		t.Fatal("dsnSecure misread the query string")
	}
}
