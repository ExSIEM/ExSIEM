package main

import (
	"net/http"
	"testing"
	"time"
)

// The health listener is the only raw TCP surface in the process. Without a
// ReadHeaderTimeout, a Slowloris client that never finishes the request headers pins a
// goroutine + fd forever, and enough of them exhaust the fd limit → the Kafka readers and
// ClickHouse pool can no longer open sockets (full ingest DoS). newHealthServer must set
// finite read/idle timeouts; a zero ReadHeaderTimeout is exactly the bug this guards.
// Reverting to a bare http.ListenAndServe (which has all-zero timeouts) fails this test.
func TestHealthServerHasTimeouts(t *testing.T) {
	srv := newHealthServer(":8090", http.NewServeMux())

	if srv.ReadHeaderTimeout <= 0 {
		t.Fatalf("ReadHeaderTimeout must be > 0 (the Slowloris guard); got %v", srv.ReadHeaderTimeout)
	}
	for name, d := range map[string]time.Duration{
		"ReadTimeout":  srv.ReadTimeout,
		"WriteTimeout": srv.WriteTimeout,
		"IdleTimeout":  srv.IdleTimeout,
	} {
		if d <= 0 {
			t.Fatalf("%s must be > 0 to bound half-open/idle connections; got %v", name, d)
		}
	}
	if srv.Addr != ":8090" {
		t.Fatalf("addr not wired through; got %q", srv.Addr)
	}
	if srv.Handler == nil {
		t.Fatal("handler must be set (private mux, not DefaultServeMux)")
	}
}
