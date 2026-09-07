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

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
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
	mu           sync.Mutex
	flushSize    int
	flushTimeout time.Duration
	timer        *time.Timer
	stopTimer    bool

	pending   chan []LogRow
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
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{parseDSNAddr(dsn)},
		Auth: clickhouse.Auth{
			Database: database,
			Username: user,
			Password: pass,
		},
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
		pending:      make(chan []LogRow, pendingBatchesFor(flushers)),
	}
	for i := 0; i < flushers; i++ {
		w.flusherWG.Add(1)
		go w.flushLoop()
	}
	w.mu.Lock()
	w.resetTimerLocked()
	w.mu.Unlock()
	return w
}

func (w *BatchWriter) flushLoop() {
	defer w.flusherWG.Done()
	for rows := range w.pending {
		w.insertRows(rows)
	}
}

func (w *BatchWriter) Write(row LogRow) {
	w.mu.Lock()
	w.batch = append(w.batch, row)
	shouldFlush := len(w.batch) >= w.flushSize
	w.mu.Unlock()

	if shouldFlush {
		w.Flush()
	}
}

func (w *BatchWriter) WriteBatch(rows []LogRow) {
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
	w.batch = make([]LogRow, 0, w.flushSize)
	// Re-arm the flush timer while still holding the lock — w.timer must only be
	// touched under w.mu (Flush runs concurrently from N worker goroutines, the
	// AfterFunc goroutine, and Close).
	w.resetTimerLocked()
	w.mu.Unlock()

	w.enqueue(rows)
}

// enqueue hands a full batch to the flusher pool, blocking (backpressure) when
// pendingBatches are already queued. After Close has flipped `closed`, the
// batch is inserted synchronously instead — a late timer flush must defer,
// never drop.
func (w *BatchWriter) enqueue(rows []LogRow) {
	w.sendMu.RLock()
	if w.closed {
		w.sendMu.RUnlock()
		w.insertRows(rows)
		return
	}
	w.pending <- rows
	w.sendMu.RUnlock()
}

// insertRows performs one durable insert (with retries) and settles the stats.
func (w *BatchWriter) insertRows(rows []LogRow) {
	if err := w.insertBatch(rows); err != nil {
		fmt.Printf("[clickhouse-writer] insert error (dropped %d rows): %v\n", len(rows), err)
		w.dropped.Add(int64(len(rows)))
		return
	}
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
			time.Sleep(time.Duration(attempt) * 500 * time.Millisecond)
		}
		if err := w.tryInsertBatch(rows); err != nil {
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
		"inserted":        w.inserted.Load(),
		"dropped":         w.dropped.Load(),
		"flushes":         w.flushes.Load(),
		"last_flush_unix": w.lastFlushUnix.Load(),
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
	}
	return w.conn.Close()
}

// ── DSN Parsing (clickhouse://user:pass@host:port/db) ────────────────────────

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
