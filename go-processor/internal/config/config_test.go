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
