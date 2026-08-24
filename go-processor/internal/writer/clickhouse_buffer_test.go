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
	sendDelay time.Duration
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
	if b.sendDelay > 0 {
		time.Sleep(b.sendDelay)
	}
	b.sentTotal.Add(b.appended)
	return nil
}

func (b *fakeBatch) Rows() int                     { return int(b.appended) }
func (b *fakeBatch) Columns() []column.Interface   { return nil }
func (b *fakeBatch) Abort() error                  { return nil }
func (b *fakeBatch) Flush() error                  { return nil }
func (b *fakeBatch) IsSent() bool                  { return true }
func (b *fakeBatch) AppendStruct(any) error        { return nil }
func (b *fakeBatch) Column(int) driver.BatchColumn { return nil }

type fakeConn struct {
	driver.Conn
	sentTotal atomic.Int64
	sendDelay time.Duration
}

func (c *fakeConn) PrepareBatch(ctx context.Context, query string, opts ...driver.PrepareBatchOption) (driver.Batch, error) {
	return &fakeBatch{sentTotal: &c.sentTotal, sendDelay: c.sendDelay}, nil
}

func (c *fakeConn) Close() error { return nil }

// newTestWriter builds a BatchWriter over a fake conn (no ClickHouse) via the
// same constructor NewBatchWriter uses minus the dial — flusher goroutines
// included, so these tests exercise the real async flush path. Uses the
// default flusher count (2); tests probing the concurrency knob call
// newBatchWriter directly.
func newTestWriter(flushSize, flushTimeoutMs int) (*BatchWriter, *fakeConn) {
	conn := &fakeConn{}
	return newBatchWriter(conn, flushSize, flushTimeoutMs, 2), conn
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

// TestWriteNotBlockedBySlowInsert pins the async-flush property: a slow (or
// retrying) ClickHouse insert must NOT stall the ingest workers. Before the
// flusher-pool change, the worker whose Write crossed flushSize ran the insert
// inline — with wait_for_async_insert=1 that meant every 5000th log paused a
// Kafka consumer for the durable round trip (up to ~90s across the retry
// ladder). Here each insert takes 300ms; three batches' worth of Writes must
// complete without absorbing that latency (they only enqueue), and Close must
// still account for every row. Reverting Flush to inline insertion makes the
// write loop take ≥600ms and fails the elapsed bound.
func TestWriteNotBlockedBySlowInsert(t *testing.T) {
	const (
		flushSize = 100
		batches   = 3
	)
	conn := &fakeConn{sendDelay: 300 * time.Millisecond}
	w := newBatchWriter(conn, flushSize, 60_000, 2) // 60s timer: only size flushes

	start := time.Now()
	for i := 0; i < flushSize*batches; i++ {
		w.Write(LogRow{ID: "row"})
	}
	elapsed := time.Since(start)
	// 3 batches land on 2 flushers + the 4-deep queue — no Write should have
	// waited on an insert. Generous bound: well under one sendDelay.
	if elapsed > 150*time.Millisecond {
		t.Fatalf("Write path blocked on slow insert: %d writes took %v (insert delay is 300ms — flush ran inline?)", flushSize*batches, elapsed)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := conn.sentTotal.Load(); got != flushSize*batches {
		t.Fatalf("row loss under async flush: sent %d, wrote %d", got, flushSize*batches)
	}
}

// TestFlusherCountScalesConcurrency pins the PROCESSOR_FLUSHERS contract:
// sustained insert throughput is flushers × batchSize ÷ insert-latency, so N
// flushers must actually run N inserts in parallel. With 4 flushers and a
// 250ms insert, 4 queued batches must drain in roughly ONE latency wave
// (~250ms), not serialized (~1s). If the knob stops reaching the goroutine
// pool (hardcoded count, dropped parameter), the drain takes ≥2 waves and
// this fails — that regression is invisible to every other test, which only
// checks rows arrive eventually.
func TestFlusherCountScalesConcurrency(t *testing.T) {
	const (
		flushSize = 50
		flushers  = 4
		delay     = 250 * time.Millisecond
	)
	conn := &fakeConn{sendDelay: delay}
	w := newBatchWriter(conn, flushSize, 60_000, flushers)

	for i := 0; i < flushSize*flushers; i++ {
		w.Write(LogRow{ID: "row"})
	}
	start := time.Now()
	if err := w.Close(); err != nil { // Close waits for all in-flight inserts
		t.Fatalf("Close: %v", err)
	}
	drain := time.Since(start)

	if got := conn.sentTotal.Load(); got != flushSize*flushers {
		t.Fatalf("row loss: sent %d, wrote %d", got, flushSize*flushers)
	}
	// One parallel wave ≈ delay; serialized would be flushers × delay = 1s.
	// Allow generous scheduling slack but stay well under two waves.
	if drain > delay+200*time.Millisecond {
		t.Fatalf("%d batches with %d flushers drained in %v — inserts are serializing (expected ~one %v wave)", flushers, flushers, drain, delay)
	}
}
