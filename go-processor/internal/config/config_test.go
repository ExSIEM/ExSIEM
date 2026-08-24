package config

import (
	"runtime"
	"testing"
)

// TestWorkerCountDefaultsToCPUCount: on the smallest installations a hardcoded
// default of 8 workers oversubscribed 1–2 vCPU boxes (each worker also owns a
// Kafka reader with its own fetch buffers); the default must track the CPUs
// the runtime actually has. Reverting the default to "8" fails this test on
// any machine where GOMAXPROCS != 8.
func TestWorkerCountDefaultsToCPUCount(t *testing.T) {
	t.Setenv("PROCESSOR_WORKERS", "")
	if got, want := Load().WorkerCount, runtime.GOMAXPROCS(0); got != want {
		t.Fatalf("default WorkerCount = %d, want GOMAXPROCS(0) = %d", got, want)
	}
}

// The explicit setting must still win, and the malformed-value clamp (the
// silent zero-ingest fix) must hold.
func TestWorkerCountExplicitAndClamped(t *testing.T) {
	t.Setenv("PROCESSOR_WORKERS", "3")
	if got := Load().WorkerCount; got != 3 {
		t.Fatalf("explicit PROCESSOR_WORKERS=3 gave %d", got)
	}
	t.Setenv("PROCESSOR_WORKERS", "eight")
	if got := Load().WorkerCount; got != 1 {
		t.Fatalf("malformed PROCESSOR_WORKERS clamped to %d, want 1", got)
	}
}

// PROCESSOR_FLUSHERS: default 2, explicit wins, malformed/zero clamps to 1 (a
// zero-flusher writer would enqueue batches nothing ever drains — a stall that
// looks exactly like a ClickHouse outage).
func TestFlushersDefaultExplicitClamp(t *testing.T) {
	t.Setenv("PROCESSOR_FLUSHERS", "")
	if got := Load().Flushers; got != 2 {
		t.Fatalf("default Flushers = %d, want 2", got)
	}
	t.Setenv("PROCESSOR_FLUSHERS", "8")
	if got := Load().Flushers; got != 8 {
		t.Fatalf("explicit PROCESSOR_FLUSHERS=8 gave %d", got)
	}
	t.Setenv("PROCESSOR_FLUSHERS", "0")
	if got := Load().Flushers; got != 1 {
		t.Fatalf("PROCESSOR_FLUSHERS=0 clamped to %d, want 1", got)
	}
}
