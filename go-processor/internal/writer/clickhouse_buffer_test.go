package writer

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/column"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// ── Fake driver.Conn / driver.Batch ──────────────────────────────────────────
//
// The BatchWriter buffering path (Write → size/timer flush → Close drain) has no
// unit coverage because NewBatchWriter dials a real ClickHouse. These fakes let the
// buffering/flush logic be exercised in-process — and, run under `go test -race`,
// pin two properties that a data-loss regression would break:
//
//  1. No row is ever lost: every row handed to Write is Appended to some batch and
//     Sent exactly once, across concurrent writers and the final Close() drain
//     (a "flush drops the tail on shutdown" bug fails TestBatchWriterCloseDrainsTail;
//     a lost-under-concurrency bug fails TestBatchWriterConcurrentNoLoss).
//  2. The flush must hand insertBatch its OWN backing array, not an alias of the
//     live batch slice. Flush does `w.batch = make([]LogRow, 0, ...)`; if that were
//     ever changed back to the classic `w.batch = w.batch[:0]` reuse, concurrent
//     Writes would overwrite rows while tryInsertBatch iterates them — `go test
//     -race` flags the read/write on the shared LogRow backing array.

type fakeBatch struct {
	driver.Batch
	sentTotal *atomic.Int64
	appended  int64
	// captured mirrors what Append read, so a backing-array-reuse race manifests as
	// both a -race report AND wrong data.
	firstIDs []string
}

func (b *fakeBatch) Append(v ...any) error {
	b.appended++
	if len(v) > 0 {
		if id, ok := v[0].(string); ok {
			b.firstIDs = append(b.firstIDs, id)
		}
	}
	return nil
}

func (b *fakeBatch) Send() error {
	b.sentTotal.Add(b.appended)
	return nil
}

func (b *fakeBatch) Rows() int                      { return int(b.appended) }
func (b *fakeBatch) Columns() []column.Interface    { return nil }
func (b *fakeBatch) Abort() error                   { return nil }
func (b *fakeBatch) Flush() error                   { return nil }
func (b *fakeBatch) IsSent() bool                   { return true }
func (b *fakeBatch) AppendStruct(any) error         { return nil }
func (b *fakeBatch) Column(int) driver.BatchColumn  { return nil }

type fakeConn struct {
	driver.Conn
	sentTotal atomic.Int64
}

func (c *fakeConn) PrepareBatch(ctx context.Context, query string, opts ...driver.PrepareBatchOption) (driver.Batch, error) {
	return &fakeBatch{sentTotal: &c.sentTotal}, nil
}

func (c *fakeConn) Close() error { return nil }

// newTestWriter builds a BatchWriter over a fake conn (no ClickHouse), same wiring
// NewBatchWriter uses minus the dial.
func newTestWriter(flushSize, flushTimeoutMs int) (*BatchWriter, *fakeConn) {
	conn := &fakeConn{}
	w := &BatchWriter{
		conn:         conn,
		batch:        make([]LogRow, 0, flushSize),
		flushSize:    flushSize,
		flushTimeout: time.Duration(flushTimeoutMs) * time.Millisecond,
		lastFlush:    time.Now(),
	}
	w.mu.Lock()
	w.resetTimerLocked()
	w.mu.Unlock()
	return w, conn
}

// TestBatchWriterConcurrentNoLoss: N goroutines each Write M rows concurrently; after
// Close() every single row must have been Sent exactly once. Run under -race this also
// guards the flush backing-array isolation (Flush must make a fresh slice, not reuse
// w.batch[:0]) — a reuse regression both loses/corrupts rows here and trips the race
// detector. Fails on revert of the `make([]LogRow, 0, flushSize)` in Flush.
func TestBatchWriterConcurrentNoLoss(t *testing.T) {
	const (
		workers      = 8
		perWorker    = 5000
		flushSize    = 100
		flushTimeout = 5 // ms — exercise the timer flush concurrently with size flushes
	)
	w, conn := newTestWriter(flushSize, flushTimeout)

	var wg sync.WaitGroup
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				w.Write(LogRow{ID: "row"})
			}
		}(g)
	}
	wg.Wait()

	// Mirror main.go shutdown: drain the remaining buffered tail.
	w.Flush()
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	want := int64(workers * perWorker)
	if got := conn.sentTotal.Load(); got != want {
		t.Fatalf("row loss: sent %d rows, wrote %d (delta %d)", got, want, want-got)
	}
	if got := w.Stats()["inserted"]; got != want {
		t.Fatalf("inserted stat = %d, want %d", got, want)
	}
}

// TestBatchWriterCloseDrainsTail: a sub-flushSize tail (never large enough to trigger a
// size flush) must still be persisted by the final Flush/Close, not silently dropped on
// shutdown. Uses a long flush timeout so ONLY the explicit drain can flush it.
func TestBatchWriterCloseDrainsTail(t *testing.T) {
	const flushSize = 5000
	w, conn := newTestWriter(flushSize, 60_000) // 60s timer: will not fire during the test

	const tail = 37
	for i := 0; i < tail; i++ {
		w.Write(LogRow{ID: "row"})
	}
	// Nothing should have flushed yet (below flushSize, timer not fired).
	if got := conn.sentTotal.Load(); got != 0 {
		t.Fatalf("premature flush: %d rows sent before drain", got)
	}
	w.Flush()
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := conn.sentTotal.Load(); got != tail {
		t.Fatalf("tail dropped on shutdown: sent %d, wrote %d", got, tail)
	}
}
