package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// oldResolveUser is the pre-fix implementation: a full /etc/passwd read + split on EVERY
// call. Kept here as the parity oracle — the fix must not change what any uid resolves to.
func oldResolveUser(uid uint32) string {
	data, err := os.ReadFile("/etc/passwd")
	if err == nil {
		want := strconv.FormatUint(uint64(uid), 10)
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.Split(line, ":")
			if len(parts) >= 3 && parts[2] == want {
				return parts[0]
			}
		}
	}
	return strconv.FormatUint(uint64(uid), 10)
}

func resetUserCache() {
	userMu.Lock()
	userCache = nil
	userCacheAt = time.Time{}
	userMu.Unlock()
}

// resolveUser runs on every decoded event inside the single-threaded ring-buffer drain
// loop. Re-reading /etc/passwd per event let an unprivileged local user outrun the drain
// loop with a cheap kill() flood, overflowing the ring buffer so their REAL
// exec/ptrace/setuid events were silently dropped (EDR blinding). The /etc/passwd parse
// must happen once per TTL, not once per event — reverting to the per-call read fails this.
func TestResolveUserParsesPasswdOncePerTTL(t *testing.T) {
	resetUserCache()

	resolveUser(0)
	userMu.Lock()
	firstParse := userCacheAt
	userMu.Unlock()
	if firstParse.IsZero() {
		t.Fatal("first resolveUser call must populate the cache")
	}

	for i := 0; i < 10000; i++ {
		resolveUser(0)
	}
	userMu.Lock()
	afterHits := userCacheAt
	userMu.Unlock()
	if !afterHits.Equal(firstParse) {
		t.Fatalf("10k cache HITS re-parsed /etc/passwd (cache stamp moved %v → %v)", firstParse, afterHits)
	}

	// The critical regression: a uid ABSENT from /etc/passwd (LDAP/SSSD users, which fall
	// back to the numeric form) must NOT trigger a re-read per call — otherwise the
	// amplification returns for exactly the events an attacker can mint under a fresh uid.
	const absentUID = 4294967294
	for i := 0; i < 10000; i++ {
		resolveUser(absentUID)
	}
	userMu.Lock()
	afterMisses := userCacheAt
	userMu.Unlock()
	if !afterMisses.Equal(firstParse) {
		t.Fatalf("10k cache MISSES re-parsed /etc/passwd per call (stamp moved %v → %v)", firstParse, afterMisses)
	}
}

// Per-event cost must be a map lookup, not an O(/etc/passwd) parse. TotalAlloc is
// cumulative (GC does not reduce it), so this cleanly separates the two regimes.
func TestResolveUserIsAllocationBounded(t *testing.T) {
	resetUserCache()
	resolveUser(0) // warm the cache; the parse itself is expected to allocate

	var m1, m2 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m1)
	for i := 0; i < 20000; i++ {
		resolveUser(0)
	}
	runtime.ReadMemStats(&m2)

	// 20k pre-fix calls would parse /etc/passwd 20k times (megabytes+). Cached lookups
	// allocate only the small uid strings.
	const limit = 4 << 20 // 4 MB
	if delta := m2.TotalAlloc - m1.TotalAlloc; delta > limit {
		t.Fatalf("20k cached resolveUser calls allocated %d bytes — the passwd parse is not memoized (want < %d)", delta, limit)
	}
}

// The memoized lookup must resolve every uid exactly as the old linear scan did.
func TestResolveUserParityWithLinearScan(t *testing.T) {
	if _, err := os.ReadFile("/etc/passwd"); err != nil {
		t.Skip("no readable /etc/passwd on this host")
	}
	resetUserCache()
	for _, uid := range []uint32{0, 1, 2, 65534, 1000, 4294967294} {
		if got, want := resolveUser(uid), oldResolveUser(uid); got != want {
			t.Errorf("uid %d: memoized %q != linear-scan %q", uid, got, want)
		}
	}
}
