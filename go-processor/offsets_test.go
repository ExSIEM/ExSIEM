package main

// ExSIEM — release regression test (2.1402.0 audit AGT-08, AGT-10, AGT-17).

import (
	"testing"
	"time"

	"github.com/ExSIEM/ExSIEM-fixed/go-processor/internal/config"
	"github.com/segmentio/kafka-go"
)

func msgAt(partition int, offset int64) kafka.Message {
	return kafka.Message{Topic: "exsiem.raw-logs", Partition: partition, Offset: offset}
}

// An offset is committable only when it and EVERY earlier fetched offset of
// its partition are done: a durable row behind a row still in flight (or
// dropped) must not move the group past the unfinished one.
func TestOffsetTrackerCommitsOnlyAContiguousDonePrefix(t *testing.T) {
	tr := newOffsetTracker()
	d10 := tr.Track(msgAt(0, 10))
	d11 := tr.Track(msgAt(0, 11))
	d12 := tr.Track(msgAt(0, 12))
	if got := tr.Commit(); len(got) != 0 {
		t.Fatalf("nothing is done yet, but Commit returned %v", got)
	}
	d12()
	d11()
	if got := tr.Commit(); len(got) != 0 {
		t.Fatalf("offset 10 is still in flight: committing %v would skip it", got)
	}
	if tr.Pending() != 3 {
		t.Fatalf("pending=%d want 3", tr.Pending())
	}
	d10()
	got := tr.Commit()
	if len(got) != 1 || got[0].Offset != 12 || got[0].Partition != 0 || got[0].Topic != "exsiem.raw-logs" {
		t.Fatalf("want one commit at offset 12 (kafka-go stores 13), got %v", got)
	}
	if tr.Pending() != 0 {
		t.Fatalf("pending=%d after the prefix was committed", tr.Pending())
	}
	if again := tr.Commit(); len(again) != 0 {
		t.Fatalf("a commit point is returned once, got %v again", again)
	}
	d10() // a second call is harmless
}

// A message that is never acked (its row was dropped) holds its partition's
// commit point forever — so a restart redelivers it — while other partitions
// commit normally.
func TestOffsetTrackerNeverCommitsPastAnUnackedMessage(t *testing.T) {
	tr := newOffsetTracker()
	_ = tr.Track(msgAt(0, 5)) // dropped: never done
	tr.Track(msgAt(0, 6))()
	tr.Track(msgAt(1, 40))()
	tr.Track(msgAt(1, 41))()
	got := tr.Commit()
	if len(got) != 1 || got[0].Partition != 1 || got[0].Offset != 41 {
		t.Fatalf("want only partition 1 committed at 41, got %v", got)
	}
	for i := 0; i < 3; i++ {
		if more := tr.Commit(); len(more) != 0 {
			t.Fatalf("partition 0 committed past its unacked offset 5: %v", more)
		}
	}
	if tr.Pending() != 2 {
		t.Fatalf("pending=%d want 2 (5 and 6 of partition 0)", tr.Pending())
	}
}

// AGT-17: a first-ever insert that never completes is a stall (last_flush_unix
// is still 0); an idle writer never is; a writer that inserted recently is not.
func TestWriterStalledCountsTheFirstInsert(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	old := now.Add(-6 * time.Minute).Unix()
	cases := []struct {
		name  string
		stats map[string]int64
		want  bool
	}{
		{"first insert hung six minutes", map[string]int64{"inflight": 10, "last_flush_unix": 0, "pending_since_unix": old}, true},
		{"first insert pending one minute", map[string]int64{"inflight": 10, "last_flush_unix": 0, "pending_since_unix": now.Add(-time.Minute).Unix()}, false},
		{"idle after an old insert", map[string]int64{"inflight": 0, "last_flush_unix": old, "pending_since_unix": old}, false},
		{"rows waiting since an old insert", map[string]int64{"inflight": 3, "last_flush_unix": old, "pending_since_unix": old}, true},
		{"rows just started waiting after an old insert", map[string]int64{"inflight": 3, "last_flush_unix": old, "pending_since_unix": now.Add(-10 * time.Second).Unix()}, false},
		{"recent insert", map[string]int64{"inflight": 3, "last_flush_unix": now.Add(-30 * time.Second).Unix(), "pending_since_unix": old}, false},
	}
	for _, c := range cases {
		if got := writerStalled(c.stats, now); got != c.want {
			t.Errorf("%s: writerStalled=%v want %v", c.name, got, c.want)
		}
	}
}

// AGT-10: the custom-parser control reader dials with the configured
// TLS/SASL dialer, like the raw-logs readers.
func TestCustomParsersReaderUsesTheConfiguredDialer(t *testing.T) {
	cfg := &config.Config{KafkaBrokers: []string{"broker:9093"}, CustomParsersTopic: "exsiem.custom-parsers", KafkaSSL: true, KafkaSASLUser: "u", KafkaSASLPassword: "p", KafkaSASLMechanism: "scram-sha-512"}
	dialer, err := kafkaDialer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rc := customParsersReaderConfig(cfg, dialer)
	if rc.Dialer != dialer || rc.Dialer.TLS == nil || rc.Dialer.SASLMechanism == nil {
		t.Fatalf("custom-parser reader does not use the TLS/SASL dialer: %+v", rc.Dialer)
	}
	if rc.Topic != cfg.CustomParsersTopic || rc.Partition != 0 || rc.StartOffset != kafka.FirstOffset {
		t.Fatalf("control reader shape changed: %+v", rc)
	}
}
