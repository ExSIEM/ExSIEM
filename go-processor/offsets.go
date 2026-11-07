package main

// Commit-after-durable offset tracking (2.1402.0 audit AGT-08).
//
// The consume loop used reader.ReadMessage with CommitInterval: 1s. kafka-go's
// ReadMessage queues the offset for commit the moment it RETURNS the message —
// before the row is parsed, before it reaches the batch writer, long before
// ClickHouse has it. A crash, an OOM kill or a SIGKILL with rows buffered,
// queued or mid-retry lost them for good: the group's offset was already past
// them, and the disk spool only ever sees a batch after its retries fail.
//
// Now the loop uses FetchMessage (no automatic commit) and this tracker. Each
// fetched message is registered in fetch order per partition and handed a
// done callback; the writer calls it once the row is durable (inserted, or
// fsynced to the spool), and every other outcome (skipped, malformed, punted
// to Kafka) calls it straight away. Commit() returns, per partition, the
// highest offset with EVERY earlier fetched offset done — a contiguous prefix —
// and only that is committed. A row that is never acked (dropped) holds its
// partition's commit point where it is, so a restart redelivers it: delivery
// is at-least-once, never at-most-once.

import (
	"sync"

	"github.com/segmentio/kafka-go"
)

type trackedOffset struct {
	offset int64
	done   bool
}

type partitionTrack struct {
	topic     string
	entries   []*trackedOffset // fetch order, oldest first
	committed int64            // highest offset already returned by Commit (-1: none)
}

type offsetTracker struct {
	mu      sync.Mutex
	parts   map[int]*partitionTrack
	pending int // fetched, not yet done-and-committable
}

func newOffsetTracker() *offsetTracker {
	return &offsetTracker{parts: map[int]*partitionTrack{}}
}

// Track registers a fetched message and returns the callback that marks it
// done. The callback is safe to call from any goroutine, and more than once.
func (t *offsetTracker) Track(msg kafka.Message) func() {
	e := &trackedOffset{offset: msg.Offset}
	t.mu.Lock()
	p := t.parts[msg.Partition]
	if p == nil {
		p = &partitionTrack{topic: msg.Topic, committed: -1}
		t.parts[msg.Partition] = p
	}
	p.entries = append(p.entries, e)
	t.pending++
	t.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			e.done = true
			t.mu.Unlock()
		})
	}
}

// Commit returns the messages to commit: for each partition whose contiguous
// done prefix advanced since the last call, the last offset of that prefix
// (kafka-go commits offset+1, the next one to read). The prefix is forgotten.
func (t *offsetTracker) Commit() []kafka.Message {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []kafka.Message
	for partition, p := range t.parts {
		n := 0
		for n < len(p.entries) && p.entries[n].done {
			n++
		}
		if n == 0 {
			continue
		}
		last := p.entries[n-1].offset
		// Drop the committed prefix; copy so the backing array does not grow forever.
		rest := make([]*trackedOffset, len(p.entries)-n)
		copy(rest, p.entries[n:])
		p.entries = rest
		t.pending -= n
		if last > p.committed {
			p.committed = last
			out = append(out, kafka.Message{Topic: p.topic, Partition: partition, Offset: last})
		}
	}
	return out
}

// Pending is how many fetched messages are not yet behind a commit point —
// the consume loop stops fetching while it is over its bound.
func (t *offsetTracker) Pending() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pending
}
