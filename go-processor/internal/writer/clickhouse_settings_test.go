package writer

import "testing"

// The ingest connection MUST wait for the async insert to durably flush before Send()
// returns. With wait_for_async_insert=0 the server ACKs into its in-memory async buffer
// before flushing to the MergeTree, so batch.Send() returns success for rows that are
// not yet durable; a ClickHouse restart or a deferred async-flush failure then drops
// them server-side AFTER the client saw success — invisible to the 3-attempt retry loop
// in insertBatch, tallied as `inserted` (not `dropped`), and the Kafka offset commits
// past them. That is silent, unrecoverable loss of security logs. Reverting this setting
// to 0 re-opens the loss and fails this test.
func TestAsyncInsertWaitsForFlush(t *testing.T) {
	got, ok := insertSettings["wait_for_async_insert"]
	if !ok {
		t.Fatal("insertSettings must set wait_for_async_insert")
	}
	if v, isInt := got.(int); !isInt || v != 1 {
		t.Fatalf("wait_for_async_insert must be 1 (block until durable flush so the retry loop + drop accounting are correct); got %v (%T)", got, got)
	}
}

// async_insert stays enabled (server-side coalescing) — the durability comes from
// wait_for_async_insert=1, not from disabling async_insert. This pins that the setting
// pair is the intended (enabled + waited) combination, not accidentally both off.
func TestAsyncInsertStillEnabled(t *testing.T) {
	if v, ok := insertSettings["async_insert"].(int); !ok || v != 1 {
		t.Fatalf("async_insert must remain 1 (client already batches; server-side coalescing retained); got %v", insertSettings["async_insert"])
	}
}
