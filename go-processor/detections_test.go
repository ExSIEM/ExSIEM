package main

// ExSIEM — release regression test.
//
// A line's offset is committed only when BOTH of its outcomes are durable: the
// row (ClickHouse or the spool) and, when the line matched a detection, the
// detection on its topic. Before, the row alone settled the offset — with
// ClickHouse healthy and the detection topic unavailable the publish failed, a
// counter went up, the offset moved on, and the detection could never be
// raised again.

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand"
	"sync"
	"testing"

	"github.com/ExSIEM/ExSIEM-fixed/go-processor/internal/config"
	"github.com/ExSIEM/ExSIEM-fixed/go-processor/internal/writer"
	"github.com/segmentio/kafka-go"
)

// A broker that takes every topic except, while down, the detection topic.
type fakeBroker struct {
	mu             sync.Mutex
	detectionsDown bool
	attempts       int
	delivered      []kafka.Message
}

func (f *fakeBroker) WriteMessages(_ context.Context, msgs ...kafka.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range msgs {
		if m.Topic == "exsiem.detections" {
			f.attempts++
			if f.detectionsDown {
				return errors.New("detection topic unavailable")
			}
		}
		f.delivered = append(f.delivered, m)
	}
	return nil
}

func (f *fakeBroker) setDown(down bool) {
	f.mu.Lock()
	f.detectionsDown = down
	f.mu.Unlock()
}

func (f *fakeBroker) detections() []DetectionMessage {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []DetectionMessage
	for _, m := range f.delivered {
		if m.Topic != "exsiem.detections" {
			continue
		}
		var d DetectionMessage
		_ = json.Unmarshal(m.Value, &d)
		out = append(out, d)
	}
	return out
}

// ClickHouse, healthy: every row is durable at once.
type healthyClickHouse struct{ rows []writer.LogRow }

func (h *healthyClickHouse) WriteAcked(row writer.LogRow, ack writer.Ack) {
	h.rows = append(h.rows, row)
	if ack != nil {
		ack()
	}
}

const detectionLine = `Detected Mimikatz sekurlsa::logonpasswords against lsass.exe on host WS12`

func rawMessage(t *testing.T, offset int64, line string) kafka.Message {
	t.Helper()
	b, err := json.Marshal(RawLogMessage{TenantID: "tenant-a", Line: line})
	if err != nil {
		t.Fatal(err)
	}
	return kafka.Message{Topic: "exsiem.raw-logs", Partition: 0, Offset: offset, Value: b}
}

func newTestProcessor(broker *fakeBroker, ch *healthyClickHouse) *processor {
	p := &processor{cfg: &config.Config{}, chWriter: ch, producer: broker, rng: rand.New(rand.NewSource(1))}
	p.outbox = newDetectionOutbox(p.writeDetection)
	return p
}

func committed(tr *offsetTracker) int64 {
	last := int64(-1)
	for _, m := range tr.Commit() {
		last = m.Offset
	}
	return last
}

func TestOffsetWaitsForTheDetectionWhenItsTopicIsUnavailable(t *testing.T) {
	broker := &fakeBroker{detectionsDown: true}
	ch := &healthyClickHouse{}
	p := newTestProcessor(broker, ch)
	tracker := newOffsetTracker()

	msg := rawMessage(t, 0, detectionLine)
	p.processMessage(msg, tracker.Track(msg))

	if len(ch.rows) != 1 {
		t.Fatalf("the row must still be stored while the detection topic is down; stored %d", len(ch.rows))
	}
	if got := committed(tracker); got != -1 {
		t.Fatalf("offset %d became committable with its detection unpublished — the detection is lost on the next commit", got)
	}
	if p.outbox.Len() != 1 {
		t.Fatalf("the unpublished detection must be kept for retry; outbox holds %d", p.outbox.Len())
	}

	// Still down: a retry leaves it waiting, and the offset where it was.
	if left := p.outbox.Flush(); left != 1 {
		t.Fatalf("a retry against a topic that is still down must keep the detection; %d left", left)
	}
	if got := committed(tracker); got != -1 {
		t.Fatalf("offset %d was committed after a FAILED retry", got)
	}

	// The topic comes back: the detection is delivered, then the offset moves.
	broker.setDown(false)
	if left := p.outbox.Flush(); left != 0 {
		t.Fatalf("the detection must be delivered once the topic is back; %d left", left)
	}
	ds := broker.detections()
	if len(ds) != 1 || ds[0].TenantID != "tenant-a" || len(ds[0].InvolvedLogs) != 1 || ds[0].InvolvedLogs[0] != ch.rows[0].ID {
		t.Fatalf("exactly the held detection must reach the topic, naming the stored row; got %+v", ds)
	}
	if got := committed(tracker); got != 0 {
		t.Fatalf("offset 0 must be committable once row and detection are both durable; got %d", got)
	}
}

func TestALineWithNoDetectionIsSettledByItsRowAlone(t *testing.T) {
	broker := &fakeBroker{detectionsDown: true}
	p := newTestProcessor(broker, &healthyClickHouse{})
	tracker := newOffsetTracker()
	msg := rawMessage(t, 0, `Nov 21 10:00:00 host cron[1]: job finished`)
	p.processMessage(msg, tracker.Track(msg))
	if got := committed(tracker); got != 0 {
		t.Fatalf("a line that raises no detection must not wait on the detection topic; committed %d", got)
	}
}

func TestHeldDetectionsAreDeliveredInOrderAndNothingOvertakesThem(t *testing.T) {
	broker := &fakeBroker{detectionsDown: true}
	ch := &healthyClickHouse{}
	p := newTestProcessor(broker, ch)
	tracker := newOffsetTracker()
	for i := int64(0); i < 3; i++ {
		msg := rawMessage(t, i, detectionLine)
		p.processMessage(msg, tracker.Track(msg))
	}
	if broker.attempts != 1 {
		t.Fatalf("with a backlog waiting, a new detection queues behind it instead of trying the failed topic again; %d attempts", broker.attempts)
	}
	broker.setDown(false)
	// A fourth arrives after the topic is back but before the retry ran: it
	// must not be published ahead of the three already waiting.
	msg := rawMessage(t, 3, detectionLine)
	p.processMessage(msg, tracker.Track(msg))
	if n := len(broker.detections()); n != 0 {
		t.Fatalf("a new detection overtook %d waiting ones", p.outbox.Len())
	}
	if left := p.outbox.Flush(); left != 0 {
		t.Fatalf("%d detection(s) left after the topic came back", left)
	}
	ds := broker.detections()
	if len(ds) != 4 {
		t.Fatalf("all four detections must be delivered; got %d", len(ds))
	}
	for i, d := range ds {
		if d.InvolvedLogs[0] != ch.rows[i].ID {
			t.Fatalf("detection %d was delivered out of order", i)
		}
	}
	if got := committed(tracker); got != 3 {
		t.Fatalf("every offset must be committable once all are delivered; got %d", got)
	}
}

func TestBothDoneFiresOnceAndOnlyAfterBothHalves(t *testing.T) {
	n := 0
	row, det := bothDone(func() { n++ })
	row()
	row()
	if n != 0 {
		t.Fatal("done fired with only the row durable")
	}
	det()
	det()
	row()
	if n != 1 {
		t.Fatalf("done must fire exactly once, after both halves; fired %d time(s)", n)
	}
	n = 0
	row, det = bothDone(func() { n++ })
	det()
	if n != 0 {
		t.Fatal("done fired with only the detection published")
	}
	row()
	if n != 1 {
		t.Fatalf("done must fire once both halves are in, whichever came first; fired %d", n)
	}
}
