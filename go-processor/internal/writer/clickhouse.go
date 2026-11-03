// Package writer provides a high-throughput ClickHouse batch writer.
// Accumulates parsed logs into batches and flushes via a single INSERT.
// Target: >500K rows/sec throughput with low memory overhead.
package writer

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"crypto/tls"
	"encoding/json"
	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// LogRow is one row to insert into ClickHouse security_logs.
type LogRow struct {
	ID               string
	TenantID         string
	Timestamp        time.Time
	Source           string
	Level            string
	Category         string
	Message          string
	SourceIP         string
	DestIP           string
	Port             uint16
	Protocol         string
	Action           string
	User             string
	Hostname         string
	Application      string
	RawLine          string
	ParserUsed       string
	AIThreatScore    float32
	AICategory       string
	AIMitreTechnique string
	AIConfidence     float32
	AIAction         string
	// CustomFields carries tenant custom-parser fields into the
	// custom_fields Map(LowCardinality(String), String) column. nil is
	// normalized to an empty map at append time.
	CustomFields map[string]string
}

// Ack is called once a row is DURABLE — inserted into ClickHouse, or written
// and fsynced to the disk spool. The consume loop commits a Kafka offset only
// after every message up to it has been acked (go-processor/main.go
// offsetTracker; 2.1402.0 audit AGT-08). A row that is dropped is never acked,
// so its offset is never committed and Kafka redelivers it after a restart.
type Ack func()

// pendingBatch is one batch on its way to a flusher, with the acks of its rows.
type pendingBatch struct {
	rows []LogRow
	acks []Ack
}

// BatchWriter accumulates rows and flushes to ClickHouse in batches.
//
// Inserts run on dedicated flusher goroutines, NOT on the caller: previously
// the worker that pushed the batch over flushSize executed insertBatch inline,
// so with wait_for_async_insert=1 that worker stopped consuming Kafka for the
// full durable-insert round trip — and on a ClickHouse hiccup, for the whole
// 3-attempt retry ladder (~90s worst case). Flush now hands the batch to a
// bounded queue drained by flusherCount goroutines; workers only block when
// pendingBatches full batches are already queued, which is exactly the
// backpressure we want when ClickHouse can't keep up (bounded memory:
// ~(pendingBatches+flusherCount+1)×flushSize rows resident worst case).
type BatchWriter struct {
	conn         driver.Conn
	batch        []LogRow
	batchAcks    []Ack
	mu           sync.Mutex
	flushSize    int
	flushTimeout time.Duration
	timer        *time.Timer
	stopTimer    bool

	pending   chan pendingBatch
	flusherWG sync.WaitGroup
	// sendMu serializes enqueue against Close's channel-close (a send on a
	// closed channel panics). Enqueuers hold the read side; Close takes the
	// write side to flip closed, after which late batches (e.g. a racing timer
	// flush) insert synchronously — deferred, never lost.
	sendMu sync.RWMutex
	closed bool

	// stats
	inserted  atomic.Int64
	dropped   atomic.Int64
	flushes   atomic.Int64
	lastFlush time.Time
	// Unix seconds of the last successful insert, readable without the mutex
	// (the /health handler runs on another goroutine).
	lastFlushUnix atomic.Int64
	// Rows currently buffered or queued — what "stalled" must be measured
	// against: an idle topic is not a stalled writer.
	inflight atomic.Int64
	// Unix seconds at which inflight last rose from zero — when the oldest row
	// still waiting started to wait. "Stalled" is measured from the later of
	// this and the last successful insert, so a FIRST insert that never
	// completes (lastFlushUnix still 0) is a stall too (AGT-17).
	pendingSinceUnix atomic.Int64
	// Rows dropped without an ack (insert failed and the spool could not take
	// them): their Kafka offsets are never committed.
	unacked atomic.Int64

	// spool: a batch that exhausts its retries is written here as JSON and
	// replayed later instead of being dropped. Kafka offsets auto-commit on a
	// timer decoupled from inserts, so before this a ClickHouse restart lost
	// every batch in flight — offsets already past them, nothing to replay.
	spoolDir    string
	spoolMaxB   int64
	spooled     atomic.Int64
	spoolDrops  atomic.Int64
	spoolReplay atomic.Int64
	replayStop  chan struct{}
	replayWG    sync.WaitGroup
	// insertFn is the durable insert; tests substitute it.
	insertFn func([]LogRow) error
}

// Sustained throughput ≈ flushers × flushSize ÷ insert-latency, because each
// durable insert (wait_for_async_insert=1) waits out the server-side async
// flush. flushers is env-tunable (PROCESSOR_FLUSHERS via config): 2 is right
// for a small box with a local ClickHouse; a 500K+ EPS chassis or a remote
// ClickHouse (latency multiplies straight into the formula) needs more. The
// pending queue scales with it so backpressure engages at the same multiple
// of in-flight work regardless of the setting.
func pendingBatchesFor(flushers int) int { return 2 * flushers }

// insertSettings are the ClickHouse session settings for the ingest connection.
//
// wait_for_async_insert MUST be 1. With async_insert=1 and wait_for_async_insert=0 the
// server ACKs the INSERT the moment rows land in its in-memory async buffer — BEFORE
// they are flushed to the security_logs MergeTree — so batch.Send() returns nil for
// rows that are not yet durable. A ClickHouse restart or a deferred async-flush failure
// (disk full, parts-limit, a row rejected at merge) then drops those rows server-side,
// AFTER the client already saw success. The 3-attempt retry loop in insertBatch can only
// react to errors that surface before Send() returns, so it is bypassed entirely for
// that dominant failure class, and the lost rows are tallied as `inserted` (never
// `dropped`) — a silent, unrecoverable loss of security logs that the stats actively
// hide (and the Kafka offset auto-commits past them). Setting it to 1 makes Send() block
// until the async insert is durably flushed, so real write errors surface to the retry
// loop and the drop accounting, restoring the zero-drop guarantee. The writer already
// batches client-side (flushSize), so async_insert's server-side coalescing is retained
// without sacrificing durability.
var insertSettings = clickhouse.Settings{
	"async_insert":                 1,
	"wait_for_async_insert":        1,
	"async_insert_max_data_size":   10_000_000,
	"async_insert_busy_timeout_ms": 200,
	// insertBatch below retries up to 3 times on failure, which is exactly how
	// the same block gets presented twice. Opt these inserts into block-hash
	// dedup so the retry is idempotent rather than duplicating the batch; a
	// plain MergeTree has no key to collapse a duplicate afterwards, so it is
	// permanent and inflates every count an analyst sees. The server-side half
	// (non_replicated_deduplication_window on the table, or Keeper for
	// ReplicatedMergeTree) is set by the Node client's DDL — this setting alone
	// is inert without it.
	"async_insert_deduplicate": 1,
}

func NewBatchWriter(dsn, cfgUser, cfgPass, cfgDB string, flushSize, flushTimeoutMs, flushers int) (*BatchWriter, error) {
	// Resolve auth from the dedicated CLICKHOUSE_USER/PASSWORD/DB config (a common
	// pattern when the DSN is kept credential-free), but let a DSN that actually
	// embeds credentials / a database path win. Previously these config fields were
	// loaded and never used — the writer parsed the DSN only — so setting the env
	// vars was silently ignored and any non-default deployment authed as
	// default/empty against db "exsiem", failing auth and dropping every batch.
	user, pass, database := cfgUser, cfgPass, cfgDB
	if dsnHasCreds(dsn) {
		user = parseDSNUser(dsn)
		pass = parseDSNPass(dsn)
	}
	if dsnHasDBPath(dsn) {
		database = parseDSNDB(dsn)
	}
	// TLS when the DSN asks for it (?secure=true) or CLICKHOUSE_SECURE=true.
	// dsnParts strips the query string, so "secure=true" used to be silently
	// discarded and the password went over a plaintext native connection.
	var tlsCfg *tls.Config
	if dsnSecure(dsn) || strings.EqualFold(os.Getenv("CLICKHOUSE_SECURE"), "true") {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{parseDSNAddr(dsn)},
		Auth: clickhouse.Auth{
			Database: database,
			Username: user,
			Password: pass,
		},
		TLS:         tlsCfg,
		Settings:    insertSettings,
		Compression: &clickhouse.Compression{Method: clickhouse.CompressionLZ4},
		// Every flusher needs a connection of its own or the pool serializes
		// the very concurrency PROCESSOR_FLUSHERS asks for; keep headroom for
		// the Ping and stragglers.
		MaxOpenConns:    maxInt(8, flushers+2),
		MaxIdleConns:    maxInt(4, flushers),
		ConnMaxLifetime: time.Hour,
	})
	if err != nil {
		return nil, fmt.Errorf("clickhouse open: %w", err)
	}
	if err := conn.Ping(context.Background()); err != nil {
		return nil, fmt.Errorf("clickhouse ping: %w", err)
	}
	if dir := spoolDirFromEnv(); dir != "" {
		if err := CheckSpoolDir(dir); err != nil {
			conn.Close()
			return nil, fmt.Errorf("spool dir %q is not usable (%v): set PROCESSOR_SPOOL_DIR to a writable directory (the image uses /var/lib/exsiem-processor/spool), or PROCESSOR_SPOOL_DIR=off to run without the disk spool", dir, err)
		}
	}

	return newBatchWriter(conn, flushSize, flushTimeoutMs, flushers), nil
}

// newBatchWriter wires a BatchWriter over an established conn — shared by
// NewBatchWriter and the unit tests (which substitute a fake conn).
func newBatchWriter(conn driver.Conn, flushSize, flushTimeoutMs, flushers int) *BatchWriter {
	if flushers < 1 {
		flushers = 1
	}
	w := &BatchWriter{
		conn:         conn,
		batch:        make([]LogRow, 0, flushSize),
		flushSize:    flushSize,
		flushTimeout: time.Duration(flushTimeoutMs) * time.Millisecond,
		lastFlush:    time.Now(),
		pending:      make(chan pendingBatch, pendingBatchesFor(flushers)),
		spoolDir:     spoolDirFromEnv(),
		spoolMaxB:    spoolMaxBytesFromEnv(),
		replayStop:   make(chan struct{}),
	}
	w.insertFn = w.tryInsertBatch
	for i := 0; i < flushers; i++ {
		w.flusherWG.Add(1)
		go w.flushLoop()
	}
	if w.spoolDir != "" {
		if err := os.MkdirAll(w.spoolDir, 0o700); err != nil {
			fmt.Printf("[clickhouse-writer] spool dir %s unusable (%v) — permanent insert failures will be DROPPED\n", w.spoolDir, err)
			w.spoolDir = ""
		} else {
			w.replayWG.Add(1)
			go w.replayLoop()
		}
	}
	w.mu.Lock()
	w.resetTimerLocked()
	w.mu.Unlock()
	return w
}

func (w *BatchWriter) flushLoop() {
	defer w.flusherWG.Done()
	for b := range w.pending {
		w.insertRows(b.rows, b.acks)
	}
}

// notePending records when rows start waiting (see pendingSinceUnix).
func (w *BatchWriter) notePending(n int64) {
	if w.inflight.Add(n) == n {
		w.pendingSinceUnix.Store(time.Now().Unix())
	}
}

func (w *BatchWriter) Write(row LogRow) { w.WriteAcked(row, nil) }

// WriteAcked buffers one row; ack (when non-nil) runs once the row is durable.
func (w *BatchWriter) WriteAcked(row LogRow, ack Ack) {
	w.notePending(1)
	w.mu.Lock()
	w.batch = append(w.batch, row)
	if ack != nil {
		w.batchAcks = append(w.batchAcks, ack)
	}
	shouldFlush := len(w.batch) >= w.flushSize
	w.mu.Unlock()

	if shouldFlush {
		w.Flush()
	}
}

func (w *BatchWriter) WriteBatch(rows []LogRow) {
	w.notePending(int64(len(rows)))
	w.mu.Lock()
	w.batch = append(w.batch, rows...)
	shouldFlush := len(w.batch) >= w.flushSize
	w.mu.Unlock()

	if shouldFlush {
		w.Flush()
	}
}

func (w *BatchWriter) Flush() {
	w.mu.Lock()
	if len(w.batch) == 0 {
		// Re-arm the one-shot timer even when there's nothing to flush. Otherwise
		// the very first timer fire before any message arrives (Kafka startup
		// handshake reliably exceeds flushTimeout) kills the periodic flush for
		// the whole process — after that, batches only flush at flushSize or on
		// Close, silently breaking the sub-second write SLA for low-volume tenants.
		w.resetTimerLocked()
		w.mu.Unlock()
		return
	}
	rows := w.batch
	acks := w.batchAcks
	w.batch = make([]LogRow, 0, w.flushSize)
	w.batchAcks = nil
	// Re-arm the flush timer while still holding the lock — w.timer must only be
	// touched under w.mu (Flush runs concurrently from N worker goroutines, the
	// AfterFunc goroutine, and Close).
	w.resetTimerLocked()
	w.mu.Unlock()

	w.enqueue(pendingBatch{rows: rows, acks: acks})
}

// enqueue hands a full batch to the flusher pool, blocking (backpressure) when
// pendingBatches are already queued. After Close has flipped `closed`, the
// batch is inserted synchronously instead — a late timer flush must defer,
// never drop.
func (w *BatchWriter) enqueue(b pendingBatch) {
	w.sendMu.RLock()
	if w.closed {
		w.sendMu.RUnlock()
		w.insertRows(b.rows, b.acks)
		return
	}
	w.pending <- b
	w.sendMu.RUnlock()
}

func runAcks(acks []Ack) {
	for _, a := range acks {
		a()
	}
}

// insertRows performs one durable insert (with retries) and settles the stats.
// The rows' acks run only once they are durable: inserted, or fsynced to the
// spool. A dropped batch acks nothing — its offsets stay uncommitted.
func (w *BatchWriter) insertRows(rows []LogRow, acks []Ack) {
	defer w.inflight.Add(-int64(len(rows)))
	if err := w.insertBatch(rows); err != nil {
		if w.spill(rows, err) {
			runAcks(acks)
			return
		}
		fmt.Printf("[clickhouse-writer] insert error (dropped %d rows; their Kafka offsets are NOT committed and are redelivered after a restart): %v\n", len(rows), err)
		w.dropped.Add(int64(len(rows)))
		w.unacked.Add(int64(len(acks)))
		return
	}
	runAcks(acks)
	w.inserted.Add(int64(len(rows)))
	w.flushes.Add(1)
	w.lastFlushUnix.Store(time.Now().Unix())
	w.mu.Lock()
	w.lastFlush = time.Now()
	w.mu.Unlock()
}

// insertBatch retries a transient ClickHouse error a few times with backoff
// before giving up. Kafka offsets auto-commit on a timer decoupled from these
// writes, so a batch dropped on the first transient error (overload/restart) is
// permanently lost — retrying recovers the common transient case. (Gating offset
// commit on durable persistence is a larger consume-loop change tracked
// separately.)
func (w *BatchWriter) insertBatch(rows []LogRow) error {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			// Backoff with jitter: three workers x N flushers retrying on the
			// same fixed schedule re-hit a recovering server in lockstep.
			base := time.Duration(attempt) * 500 * time.Millisecond
			time.Sleep(base + time.Duration(rand.Int63n(int64(base/2)+1)))
		}
		if err := w.insertFn(rows); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	return lastErr
}

func (w *BatchWriter) tryInsertBatch(rows []LogRow) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	batch, err := w.conn.PrepareBatch(ctx,
		`INSERT INTO security_logs (
			id, tenant_id, timestamp, source, level, category, message,
			source_ip, dest_ip, port, protocol, action, user, hostname,
			application, raw_line, parser_used,
			ai_threat_score, ai_category, ai_mitre_technique, ai_confidence, ai_action,
			custom_fields
		)`,
	)
	if err != nil {
		return fmt.Errorf("prepare batch: %w", err)
	}

	for _, r := range rows {
		cf := r.CustomFields
		if cf == nil {
			cf = map[string]string{}
		}
		if err := batch.Append(
			r.ID, r.TenantID, r.Timestamp, r.Source, r.Level, r.Category, r.Message,
			r.SourceIP, r.DestIP, r.Port, r.Protocol, r.Action, r.User, r.Hostname,
			r.Application, r.RawLine, r.ParserUsed,
			r.AIThreatScore, r.AICategory, r.AIMitreTechnique, r.AIConfidence, r.AIAction,
			cf,
		); err != nil {
			return fmt.Errorf("batch append: %w", err)
		}
	}
	return batch.Send()
}

// resetTimerLocked re-arms the flush timer. Caller MUST hold w.mu. After Close
// (stopTimer set) it becomes a no-op so an empty timer-Flush can't re-arm the
// timer forever on a closed writer.
func (w *BatchWriter) resetTimerLocked() {
	if w.stopTimer {
		return
	}
	if w.timer != nil {
		w.timer.Stop()
	}
	w.timer = time.AfterFunc(w.flushTimeout, func() {
		w.Flush()
	})
}

func (w *BatchWriter) Stats() map[string]int64 {
	return map[string]int64{
		"inserted":           w.inserted.Load(),
		"dropped":            w.dropped.Load(),
		"flushes":            w.flushes.Load(),
		"last_flush_unix":    w.lastFlushUnix.Load(),
		"inflight":           w.inflight.Load(),
		"pending_since_unix": w.pendingSinceUnix.Load(),
		"unacked":            w.unacked.Load(),
		"spooled":            w.spooled.Load(),
		"spool_replayed":     w.spoolReplay.Load(),
		"spool_dropped":      w.spoolDrops.Load(),
	}
}

// Close drains the buffered tail and every queued batch, waits for the
// flushers to finish their in-flight inserts, then closes the connection.
// Idempotent — a second Close only re-closes the conn.
func (w *BatchWriter) Close() error {
	w.mu.Lock()
	w.stopTimer = true
	if w.timer != nil {
		w.timer.Stop()
	}
	w.mu.Unlock()

	w.Flush() // enqueue the buffered tail (if any)

	w.sendMu.Lock()
	alreadyClosed := w.closed
	w.closed = true
	w.sendMu.Unlock()
	if !alreadyClosed {
		close(w.pending)
		w.flusherWG.Wait()
		// Stop the spool replay loop (a final pass first, so a backlog that became
		// deliverable while we were draining is not left for the next start).
		if w.spoolDir != "" {
			close(w.replayStop)
			w.replayWG.Wait()
			w.replaySpool()
		}
	}
	return w.conn.Close()
}

// ── DSN Parsing (clickhouse://user:pass@host:port/db) ────────────────────────

// RedactDSN is the DSN as it may be logged: scheme, host:port and database,
// never the userinfo (AGT-11 — the startup banner printed the DSN verbatim,
// and an embedded password with it), and never the query string (which may
// carry credentials too).
func RedactDSN(dsn string) string {
	userinfo, hostPort, dbPath, hasCreds := dsnParts(dsn)
	_ = userinfo
	scheme := ""
	if idx := indexOf(dsn, "://"); idx >= 0 {
		scheme = dsn[:idx+3]
	}
	out := scheme
	if hasCreds {
		out += "***@"
	}
	out += hostPort
	if dbPath != "" {
		out += "/" + dbPath
	}
	if strings.Contains(dsn, "?") {
		out += "?…"
	}
	return out
}

// dsnParts splits a DSN (clickhouse://user:pass@host:port/db?opts) into its parts.
// The scheme is stripped and the authority ends at the first '/'. userinfo is split
// from host:port on the LAST '@' within the authority — a host cannot contain '@',
// so any earlier '@' belongs to the password. Splitting on the FIRST '@' (the old
// behavior) mis-parsed every password containing '@': the host and password were
// both wrong, conn.Ping failed, and NewBatchWriter aborted startup on a legitimate,
// explicitly-supported DSN.
func dsnParts(dsn string) (userinfo, hostPort, dbPath string, hasCreds bool) {
	s := dsn
	if idx := indexOf(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	authority := s
	if idx := indexOf(s, "/"); idx >= 0 {
		authority = s[:idx]
		dbPath = s[idx+1:]
		if q := indexOf(dbPath, "?"); q >= 0 {
			dbPath = dbPath[:q]
		}
	}
	// Strip a trailing ?query from the authority even when there is no /db path.
	// Without this, "clickhouse://host:9000?secure=true" left "host:9000?secure=true"
	// in hostPort → clickhouse.Open couldn't resolve the host and startup aborted,
	// while the same DSN WITH a /db segment parsed fine (inconsistent hard-fail).
	if q := indexOf(authority, "?"); q >= 0 {
		authority = authority[:q]
	}
	hostPort = authority
	if idx := lastIndexOf(authority, "@"); idx >= 0 {
		userinfo = authority[:idx]
		hostPort = authority[idx+1:]
		hasCreds = true
	}
	return
}

func parseDSNAddr(dsn string) string {
	_, hostPort, _, _ := dsnParts(dsn)
	if hostPort == "" {
		return "localhost:9000"
	}
	return hostPort
}

func parseDSNDB(dsn string) string {
	// The old lastIndexOf("/") matched the SECOND slash of "clickhouse://" when the
	// DSN had no db path — so the shipped default "clickhouse://localhost:9000"
	// yielded Database "localhost:9000", every INSERT targeted a nonexistent
	// database, and all batches were dropped. dsnParts isolates the /db path cleanly.
	_, _, dbPath, _ := dsnParts(dsn)
	if dbPath != "" {
		return dbPath
	}
	return "exsiem"
}

// dsnHasCreds reports whether the DSN embeds a user[:pass]@ authority.
func dsnHasCreds(dsn string) bool {
	_, _, _, hasCreds := dsnParts(dsn)
	return hasCreds
}

// dsnHasDBPath reports whether the DSN specifies a non-empty /database path.
func dsnHasDBPath(dsn string) bool {
	_, _, dbPath, _ := dsnParts(dsn)
	return dbPath != ""
}

func parseDSNUser(dsn string) string {
	userinfo, _, _, hasCreds := dsnParts(dsn)
	if !hasCreds {
		return "default"
	}
	if cidx := indexOf(userinfo, ":"); cidx >= 0 {
		return userinfo[:cidx]
	}
	return userinfo
}

func parseDSNPass(dsn string) string {
	userinfo, _, _, _ := dsnParts(dsn)
	if cidx := indexOf(userinfo, ":"); cidx >= 0 {
		return userinfo[cidx+1:]
	}
	return ""
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func indexOf(s, sub string) int {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func lastIndexOf(s, sub string) int {
	result := -1
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			result = i
		}
	}
	return result
}

// ── Disk spool: zero-drop across a ClickHouse outage ─────────────────────────

// writeFileSync writes b to path (0600) and fsyncs it before closing.
func writeFileSync(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// syncDir fsyncs a directory so a rename inside it is durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// SpoolDir is the spool directory the writer will use (PROCESSOR_SPOOL_DIR,
// default .processor-spool), or "" when the spool is turned off.
func SpoolDir() string { return spoolDirFromEnv() }

// CheckSpoolDir creates dir and proves it writable (a probe file written,
// fsynced and removed). NewBatchWriter refuses to start when it fails
// (AGT-09): in the shipped non-root image the old relative default resolved
// to "/", the MkdirAll failed, and the writer quietly ran with no spool.
func CheckSpoolDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	probe := filepath.Join(dir, fmt.Sprintf(".probe-%d", time.Now().UnixNano()))
	if err := writeFileSync(probe, []byte("exsiem")); err != nil {
		return err
	}
	return os.Remove(probe)
}

func spoolDirFromEnv() string {
	if v := os.Getenv("PROCESSOR_SPOOL_DIR"); v != "" {
		if strings.EqualFold(v, "off") {
			return ""
		}
		return v
	}
	return ".processor-spool"
}

func spoolMaxBytesFromEnv() int64 {
	mb := int64(1024)
	if v := os.Getenv("PROCESSOR_SPOOL_MAX_MB"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			mb = n
		}
	}
	return mb * 1024 * 1024
}

func (w *BatchWriter) spoolUsage() int64 {
	var total int64
	entries, err := os.ReadDir(w.spoolDir)
	if err != nil {
		return 0
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil && !e.IsDir() {
			total += info.Size()
		}
	}
	return total
}

// spill writes a batch that exhausted its retries to the spool. Returns false
// (caller drops and counts) when the spool is off or its disk cap is reached.
func (w *BatchWriter) spill(rows []LogRow, cause error) bool {
	if w.spoolDir == "" {
		return false
	}
	b, err := json.Marshal(rows)
	if err != nil {
		return false
	}
	if w.spoolUsage()+int64(len(b)) > w.spoolMaxB {
		w.spoolDrops.Add(int64(len(rows)))
		fmt.Printf("[clickhouse-writer] spool full (%d MB cap): dropped %d rows\n", w.spoolMaxB/1024/1024, len(rows))
		return false
	}
	name := filepath.Join(w.spoolDir, fmt.Sprintf("%d-%d.json", time.Now().UnixNano(), len(rows)))
	tmp := name + ".tmp"
	// Durable before it counts: the caller acks these rows (and their Kafka
	// offsets get committed) as soon as this returns true, so the bytes and
	// the rename must survive a crash — fsync the file, then the directory.
	if err := writeFileSync(tmp, b); err != nil {
		os.Remove(tmp)
		return false
	}
	if err := os.Rename(tmp, name); err != nil {
		os.Remove(tmp)
		return false
	}
	if err := syncDir(w.spoolDir); err != nil {
		fmt.Printf("[clickhouse-writer] spool dir fsync failed (%v): %d rows NOT treated as durable\n", err, len(rows))
		return false
	}
	w.spooled.Add(int64(len(rows)))
	fmt.Printf("[clickhouse-writer] insert failed (%v): spooled %d rows to %s for replay\n", cause, len(rows), name)
	return true
}

// replaySpool inserts spooled batches oldest-first; a failure stops the pass
// (the server is still down). Returns rows replayed.
func (w *BatchWriter) replaySpool() int {
	entries, err := os.ReadDir(w.spoolDir)
	if err != nil {
		return 0
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	replayed := 0
	for _, n := range names {
		full := filepath.Join(w.spoolDir, n)
		b, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		var rows []LogRow
		if err := json.Unmarshal(b, &rows); err != nil {
			// Not a batch we wrote — park it out of the way rather than loop on it.
			os.Rename(full, full+".corrupt")
			continue
		}
		if err := w.insertFn(rows); err != nil {
			return replayed
		}
		os.Remove(full)
		w.inserted.Add(int64(len(rows)))
		w.spoolReplay.Add(int64(len(rows)))
		w.lastFlushUnix.Store(time.Now().Unix())
		replayed += len(rows)
	}
	return replayed
}

func (w *BatchWriter) replayLoop() {
	defer w.replayWG.Done()
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	// One pass at start so a backlog left by a previous run drains immediately.
	w.replaySpool()
	for {
		select {
		case <-w.replayStop:
			return
		case <-t.C:
			if n := w.replaySpool(); n > 0 {
				fmt.Printf("[clickhouse-writer] replayed %d spooled rows\n", n)
			}
		}
	}
}

// dsnSecure reports whether the DSN's query string asks for TLS (secure=true).
func dsnSecure(dsn string) bool {
	if q := strings.Index(dsn, "?"); q >= 0 {
		for _, kv := range strings.Split(dsn[q+1:], "&") {
			if strings.EqualFold(kv, "secure=true") {
				return true
			}
		}
	}
	return false
}
