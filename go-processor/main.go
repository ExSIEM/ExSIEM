// ExSIEM Go Log Processor
//
// High-throughput pipeline: Redpanda → Parse → MITRE Match → ClickHouse → Detections
//
// Architecture:
//   - N goroutines consume from Redpanda exsiem.raw-logs topic
//   - Each goroutine parses the log line using the 78-parser engine
//   - MITRE ATT&CK patterns matched in the same goroutine (zero allocation hot path)
//   - Results batched and written to ClickHouse (async insert, LZ4 compressed)
//   - Detections (MITRE hits) written back to Redpanda exsiem.detections topic
//   - AI classification sampled (configurable %) via Ollama HTTP
//
// Performance targets (8-core server):
//   - 500K EPS sustained ingestion
//   - <100ms p99 parse latency
//   - <200ms ClickHouse write latency (async insert)
//
// Usage:
//   KAFKA_BROKERS=localhost:9092 CLICKHOUSE_URL=clickhouse://localhost:9000/exsiem \
//   PROCESSOR_WORKERS=8 ./exsiem-processor

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"crypto/tls"
	"github.com/ExSIEM/ExSIEM-fixed/go-processor/internal/config"
	"github.com/ExSIEM/ExSIEM-fixed/go-processor/internal/mitre"
	"github.com/ExSIEM/ExSIEM-fixed/go-processor/internal/parser"
	"github.com/ExSIEM/ExSIEM-fixed/go-processor/internal/writer"
	"github.com/google/uuid"
	kafka "github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl/plain"
	"github.com/segmentio/kafka-go/sasl/scram"
)

// ── Message types (must match kafkaClient.ts) ────────────────────────────────

type RawLogMessage struct {
	TenantID     string `json:"tenantId"`
	Line         string `json:"line"`
	ReceivedAt   string `json:"receivedAt"`
	IngestSource string `json:"ingestSource"`
	Priority     string `json:"priority"`
	// ID is the event id Node stored the line under (OPS-12). The ClickHouse
	// row is written under it, and a punt carries it back, so one event has
	// one id on every lane instead of a fresh UUID per writer.
	ID string `json:"id,omitempty"`
}

// rowIDFor returns the producer-assigned event id when it is a UUID, or a new one.
func rowIDFor(raw RawLogMessage) string {
	if raw.ID != "" {
		if u, err := uuid.Parse(raw.ID); err == nil {
			return u.String()
		}
	}
	return uuid.New().String()
}

// requiredAcksFromEnv is the producer acknowledgement level (OPS-19).
// Default "all": a detection or punt acknowledged only by the partition leader
// is lost if that leader dies before replicating it. KAFKA_REQUIRED_ACKS=one
// trades that for latency, deliberately.
func requiredAcksFromEnv() kafka.RequiredAcks {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("KAFKA_REQUIRED_ACKS"))) {
	case "one", "1", "leader":
		return kafka.RequireOne
	case "none", "0":
		return kafka.RequireNone
	default:
		return kafka.RequireAll
	}
}

type DetectionMessage struct {
	TenantID     string   `json:"tenantId"`
	RuleID       string   `json:"ruleId"`
	RuleName     string   `json:"ruleName"`
	Severity     string   `json:"severity"`
	MitreTag     string   `json:"mitreTag"`
	Description  string   `json:"description"`
	InvolvedLogs []string `json:"involvedLogs"`
	SourceIPs    []string `json:"sourceIps"`
	TriggeredAt  string   `json:"triggeredAt"`
}

// maxRawLineBytes bounds the raw log line we retain per row. A Kafka message may
// be up to MaxBytes (~10MB); stored untruncated in RawLine and multiplied by the
// batch row count that is ~50GB resident worst case — a single misbehaving
// producer could OOM the processor. 64KiB is far larger than any real log line.
const maxRawLineBytes = 64 * 1024

// truncateUTF8 caps s to at most maxBytes without splitting a multi-byte rune
// (byte-slice truncation can leave invalid UTF-8 that downstream JSON consumers
// choke on). It trims back to the last complete rune boundary within the cap.
func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

// ── Global stats ──────────────────────────────────────────────────────────────

var (
	statProcessed atomic.Int64
	statDetected  atomic.Int64
	statErrors    atomic.Int64
	statPunted    atomic.Int64
	// Kafka ReadMessage failures. Printed before, never counted — a broker the
	// consumer could not reach looked identical to an idle topic in /health.
	statKafkaErrors atomic.Int64
	// Explicit offset commits that failed (retried by the next commit; AGT-08).
	statCommitErrors atomic.Int64
	// statSkipped counts messages with no line/tenant; statDetectionPublishErrors
	// counts detections that were counted but never reached the topic.
	// statDetectionPublishErrors counts publish ATTEMPTS that failed; a failed
	// detection is kept and retried (detectionOutbox), and statDetectionsPending
	// is how many are waiting now.
	statSkipped                atomic.Int64
	statDetectionPublishErrors atomic.Int64
	statDetectionsPending      atomic.Int64
	startTime                  = time.Now()
)

// ── Processor goroutine ───────────────────────────────────────────────────────

type processor struct {
	cfg      *config.Config
	chWriter rowWriter
	kafka    *kafka.Reader
	producer messageWriter
	outbox   *detectionOutbox
	rng      *rand.Rand
}

// rowWriter is the one method of *writer.BatchWriter the processor uses.
type rowWriter interface {
	WriteAcked(row writer.LogRow, ack writer.Ack)
}

// messageWriter is the one method of *kafka.Writer the processor uses, so a
// test can stand in a broker that refuses a topic.
type messageWriter interface {
	WriteMessages(ctx context.Context, msgs ...kafka.Message) error
}

// processMessage handles one fetched message. done marks its offset
// committable (offsetTracker): it is called once the message's outcome is
// settled — at once for a skipped, malformed or punted message, and by the
// batch writer once the stored row is durable (AGT-08). Never more than once.
func (p *processor) processMessage(msg kafka.Message, done func()) {
	var raw RawLogMessage
	if err := json.Unmarshal(msg.Value, &raw); err != nil {
		statErrors.Add(1)
		done()
		return
	}
	if raw.Line == "" || raw.TenantID == "" {
		// Counted: a producer emitting empty lines or no tenant used to vanish
		// with no trace in /health.
		statSkipped.Add(1)
		done()
		return
	}

	// Parse the log line — tenant custom parsers first (fed from the
	// exsiem.custom-parsers control topic), then the built-in format chain.
	parsed := parser.ParseWithTenant(raw.Line, raw.TenantID)

	// Punt lane (fidelity contract): this processor knows the structural
	// formats (CEF/LEEF/syslog/JSON/…) but NOT the Node side's 3,864-parser
	// vendor chain, custom tenant parsers, or AI promotion. A line our parsers
	// can't claim must NOT be frozen as "raw" at PB rates — when PUNT_TOPIC is
	// set, forward it for full-fidelity parsing instead of storing. If the
	// punt produce fails, fall through and store raw: defer fidelity, never
	// lose data.
	if parsed.ParserUsed == "raw" && p.cfg.PuntTopic != "" {
		if p.punt(raw) {
			statPunted.Add(1)
			done() // the punt produce was acknowledged by the broker
			return
		}
	}

	// MITRE ATT&CK pattern matching
	detections := mitre.Match(parsed.Message)

	// Build ClickHouse row
	id := rowIDFor(raw)
	row := writer.LogRow{
		ID:           id,
		TenantID:     raw.TenantID,
		Timestamp:    parsed.Timestamp,
		Source:       parsed.Source,
		Level:        parsed.Level,
		Category:     parsed.Category,
		Message:      parsed.Message,
		SourceIP:     parsed.SourceIP,
		DestIP:       parsed.DestIP,
		Port:         uint16(parsed.Port),
		Protocol:     parsed.Protocol,
		Action:       parsed.Action,
		User:         parsed.User,
		Hostname:     parsed.Hostname,
		Application:  parsed.Application,
		RawLine:      truncateUTF8(raw.Line, maxRawLineBytes),
		ParserUsed:   parsed.ParserUsed,
		CustomFields: parsed.Fields,
	}

	// Apply AI classification if sampled
	if p.rng.Float64() < p.cfg.AISampleRate {
		if result := p.classifyWithOllama(raw.TenantID, parsed.Message, parsed.Level); result != nil {
			row.AIThreatScore = result.ThreatScore
			row.AICategory = result.Category
			row.AIMitreTechnique = result.MitreTechnique
			row.AIConfidence = result.Confidence
			row.AIAction = result.Action
		}
	}

	// Write to ClickHouse (batched). The offset becomes committable only when
	// the row is durable: inserted, or fsynced to the spool — AND, when the
	// line matched a detection, only once that detection is on its topic too.
	// The row alone used to settle the offset: with ClickHouse healthy and the
	// detection topic unavailable, the publish failed, a counter went up, the
	// offset was committed, and the detection was gone for good — the log
	// stored, the alert for it never raised, and nothing left to retry from.
	rowDone := done
	detectionDone := func() {}
	if len(detections) > 0 {
		rowDone, detectionDone = bothDone(done)
	}
	p.chWriter.WriteAcked(row, writer.Ack(rowDone))
	statProcessed.Add(1)

	// Emit detection events if MITRE patterns matched
	if len(detections) > 0 {
		severity, techniqueID, ruleName := mitre.HighestSeverity(detections)
		detection := DetectionMessage{
			TenantID:     raw.TenantID,
			RuleID:       "mitre-" + techniqueID,
			RuleName:     ruleName,
			Severity:     severity,
			MitreTag:     techniqueID,
			Description:  fmt.Sprintf("MITRE %s detected: %s", techniqueID, ruleName),
			InvolvedLogs: []string{id},
			SourceIPs:    nonEmpty(parsed.SourceIP),
			TriggeredAt:  time.Now().UTC().Format(time.RFC3339),
		}
		p.publishDetection(detection, detectionDone)
		statDetected.Add(1)
	}
}

// bothDone splits one done callback into two: done runs once BOTH have been
// called. Each half is safe to call from any goroutine and more than once.
func bothDone(done func()) (first, second func()) {
	var mu sync.Mutex
	a, b, fired := false, false, false
	settle := func(which *bool) {
		mu.Lock()
		*which = true
		fire := a && b && !fired
		if fire {
			fired = true
		}
		mu.Unlock()
		if fire {
			done()
		}
	}
	return func() { settle(&a) }, func() { settle(&b) }
}

// punt forwards an unparseable-here line to the Node full-parse lane.
// Returns false on any produce error so the caller stores the raw row instead.
func (p *processor) punt(raw RawLogMessage) bool {
	b, err := json.Marshal(raw)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.producer.WriteMessages(ctx, kafka.Message{
		Topic: p.cfg.PuntTopic,
		Key:   []byte(raw.TenantID),
		Value: b,
	}); err != nil {
		return false
	}
	return true
}

// writeDetection makes one attempt to put a detection on its topic.
func (p *processor) writeDetection(d DetectionMessage) error {
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return p.producer.WriteMessages(ctx, kafka.Message{
		Topic: "exsiem.detections",
		Key:   []byte(d.TenantID),
		Value: b,
	})
}

// publishDetection publishes a detection and calls ack once the broker has it.
// A failed publish is not dropped: the detection goes to the outbox, which
// retries it until it is delivered, and ack — and with it the source offset —
// waits for that. If the processor stops first, the offset was never
// committed, so the line is redelivered and its detection raised again
// (at-least-once, like the row).
func (p *processor) publishDetection(d DetectionMessage, ack func()) {
	// Behind an existing backlog the detection queues rather than overtaking
	// it, and the topic that just failed is not tried once per line.
	if p.outbox.Len() == 0 {
		if err := p.writeDetection(d); err == nil {
			ack()
			return
		}
		statDetectionPublishErrors.Add(1)
	}
	p.outbox.Add(d, ack)
}

// detectionOutbox holds detections whose publish failed, oldest first, and
// retries them. It is bounded by the offset tracker, not by a size of its own:
// every entry holds an uncommitted offset, and a worker stops fetching at
// maxUncommittedPerWorker — so a detection topic that stays down slows intake
// to a stop (Kafka keeps the lines) instead of losing detections or growing
// without limit.
type detectionOutbox struct {
	mu    sync.Mutex
	items []pendingDetection
	write func(DetectionMessage) error
}

type pendingDetection struct {
	d   DetectionMessage
	ack func()
}

func newDetectionOutbox(write func(DetectionMessage) error) *detectionOutbox {
	return &detectionOutbox{write: write}
}

func (o *detectionOutbox) Len() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.items)
}

func (o *detectionOutbox) Add(d DetectionMessage, ack func()) {
	o.mu.Lock()
	o.items = append(o.items, pendingDetection{d: d, ack: ack})
	statDetectionsPending.Store(int64(len(o.items)))
	o.mu.Unlock()
}

// Flush retries the waiting detections in order and stops at the first that
// still fails (the topic is still unavailable; the rest would fail the same
// way). It returns how many are left.
func (o *detectionOutbox) Flush() int {
	for {
		o.mu.Lock()
		if len(o.items) == 0 {
			statDetectionsPending.Store(0)
			o.mu.Unlock()
			return 0
		}
		next := o.items[0]
		o.mu.Unlock()
		if err := o.write(next.d); err != nil {
			statDetectionPublishErrors.Add(1)
			return o.Len()
		}
		o.mu.Lock()
		o.items = o.items[1:]
		statDetectionsPending.Store(int64(len(o.items)))
		o.mu.Unlock()
		next.ack()
	}
}

// Run retries on an interval until ctx ends.
func (o *detectionOutbox) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			o.Flush()
		}
	}
}

// ── Ollama AI classification ──────────────────────────────────────────────────

type aiResult struct {
	ThreatScore    float32
	Category       string
	MitreTechnique string
	Confidence     float32
	Action         string
}

func (p *processor) classifyWithOllama(tenantID, message, level string) *aiResult {
	type ollamaReq struct {
		Model   string `json:"model"`
		Prompt  string `json:"prompt"`
		Stream  bool   `json:"stream"`
		Options struct {
			Temperature float64 `json:"temperature"`
			NumPredict  int     `json:"num_predict"`
		} `json:"options"`
	}
	type ollamaResp struct {
		Response string `json:"response"`
	}

	truncated := message
	if len(truncated) > 300 {
		truncated = truncated[:300]
	}

	prompt := fmt.Sprintf(`Classify this security log. Return ONLY JSON with keys: threatScore (0.0-1.0), category (string), mitreTechnique (string), confidence (0.0-1.0), action (ignore|monitor|investigate|block|escalate).
Log: level=%s msg=%s
JSON:`, level, truncated)

	reqBody, _ := json.Marshal(ollamaReq{
		Model:  p.cfg.OllamaModel,
		Prompt: prompt,
		Stream: false,
	})

	_ = reqBody
	// AI classification delegated to TypeScript aiStreamClassifier via Kafka ai-results topic.
	// The Go processor focuses on throughput; heavy AI runs in the TS service asynchronously.
	return nil
}

// ── Main ──────────────────────────────────────────────────────────────────────

func main() {
	// Row IDs are minted per processed log; without the pool every uuid.New()
	// takes the crypto/rand fast path individually (a global lock + 16-byte
	// read), which is measurable at high EPS. The pool amortizes the entropy
	// reads 16× while remaining crypto/rand-sourced. Must be set before any
	// worker goroutine starts.
	uuid.EnableRandPool()

	cfg := config.Load()

	fmt.Printf("ExSIEM Go Processor starting\n")
	fmt.Printf("  Workers:    %d\n", cfg.WorkerCount)
	fmt.Printf("  Kafka:      %v\n", cfg.KafkaBrokers)
	// Never the DSN verbatim: it may carry user:password (AGT-11).
	fmt.Printf("  ClickHouse: %s\n", writer.RedactDSN(cfg.ClickHouseURL))
	fmt.Printf("  Batch size: %d rows, flush every %dms, %d concurrent inserters\n", cfg.BatchSize, cfg.BatchFlushMs, cfg.Flushers)
	// AI classification is NOT implemented on this lane (classifyWithOllama
	// returns nil unconditionally); say so instead of advertising a sample rate.
	fmt.Printf("  AI sample:  not implemented on the Go lane (AI_SAMPLE_RATE=%.1f%% ignored; Node enriches)\n", cfg.AISampleRate*100)
	fmt.Printf("  Kafka TLS:  %v  SASL: %v  start offset: %s\n", cfg.KafkaSSL, cfg.KafkaSASLUser != "", cfg.KafkaStartOffset)
	fmt.Printf("  GOMAXPROCS: %d\n", runtime.GOMAXPROCS(0))

	// Initialize ClickHouse batch writer
	chWriter, err := writer.NewBatchWriter(cfg.ClickHouseURL, cfg.ClickHouseUser, cfg.ClickHousePass, cfg.ClickHouseDB, cfg.BatchSize, cfg.BatchFlushMs, cfg.Flushers)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ClickHouse init failed: %v\n", err)
		os.Exit(1)
	}
	defer chWriter.Close()

	// Kafka producer. Deliberately NO writer-level Topic: this one writer serves
	// TWO topics — detections (publishDetection) and the punt lane (punt → PuntTopic)
	// — and every message sets its own msg.Topic. kafka-go v0.4.47's chooseTopic
	// REJECTS a message when BOTH Writer.Topic and msg.Topic are set
	// ("Topic must not be specified for both Writer and Message"), so a writer-level
	// Topic here made BOTH WriteMessages calls fail synchronously — detections were
	// dropped and every punt fell through to a silent raw store (statPunted never
	// incremented, no forward to the Node full-parse lane). Route per-message instead.
	dialer, err := kafkaDialer(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Kafka transport config failed: %v\n", err)
		os.Exit(1)
	}
	producer := &kafka.Writer{
		Addr:                   kafka.TCP(cfg.KafkaBrokers...),
		Balancer:               &kafka.Hash{},
		BatchSize:              1000,
		BatchTimeout:           50 * time.Millisecond,
		RequiredAcks:           requiredAcksFromEnv(),
		Compression:            kafka.Lz4,
		AllowAutoTopicCreation: true,
		Transport:              &kafka.Transport{TLS: dialer.TLS, SASL: dialer.SASLMechanism},
	}
	defer producer.Close()

	// Start N worker goroutines, each with its own Kafka reader
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// One outbox for every worker: detections whose publish failed, retried
	// every two seconds until the topic takes them.
	outbox := newDetectionOutbox((&processor{producer: producer}).writeDetection)
	go outbox.Run(ctx, 2*time.Second)

	// Shutdown order (AGT-08): stop fetching (cancel), drain the writer so every
	// durable row is acked, THEN make the final commit and close the readers.
	var fetchWG, wg sync.WaitGroup
	drained := make(chan struct{})
	for i := 0; i < cfg.WorkerCount; i++ {
		wg.Add(1)
		fetchWG.Add(1)
		go func(workerID int) {
			defer wg.Done()
			reader := kafka.NewReader(kafka.ReaderConfig{
				Brokers:  cfg.KafkaBrokers,
				GroupID:  cfg.KafkaGroupID,
				Topic:    "exsiem.raw-logs",
				MinBytes: 10 * 1024,        // 10 KB
				MaxBytes: 10 * 1024 * 1024, // 10 MB
				// No CommitInterval: offsets are committed explicitly, only once
				// every row up to them is durable (offsetTracker, AGT-08).
				// Where a group with no committed offset starts. LastOffset skipped
				// the whole backlog for a first deploy, a renamed group, or an outage
				// longer than the broker's offset retention — and counted nothing.
				StartOffset:    startOffsetFor(cfg.KafkaStartOffset),
				GroupBalancers: []kafka.GroupBalancer{kafka.RoundRobinGroupBalancer{}},
				Dialer:         dialer,
			})
			defer reader.Close()

			p := &processor{
				cfg:      cfg,
				chWriter: chWriter,
				kafka:    reader,
				producer: producer,
				outbox:   outbox,
				rng:      rand.New(rand.NewSource(time.Now().UnixNano() + int64(workerID))),
			}

			tracker := newOffsetTracker()
			commit := func() {
				msgs := tracker.Commit()
				if len(msgs) == 0 {
					return
				}
				cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer ccancel()
				if err := reader.CommitMessages(cctx, msgs...); err != nil {
					// Not fatal: a later commit covers these offsets, and anything
					// never committed is redelivered (at-least-once).
					statCommitErrors.Add(1)
					fmt.Printf("[worker-%d] Kafka commit error: %v\n", workerID, err)
				}
			}
			commitStop := make(chan struct{})
			commitDone := make(chan struct{})
			go func() {
				defer close(commitDone)
				t := time.NewTicker(time.Second)
				defer t.Stop()
				for {
					select {
					case <-commitStop:
						return
					case <-t.C:
						commit()
					}
				}
			}()

			fetching := true
			for fetching {
				// Bounded: a dropped (never-acked) row holds its partition's commit
				// point, so fetching stops here rather than growing without limit;
				// /health reports the drop and a restart redelivers from it.
				for tracker.Pending() >= maxUncommittedPerWorker && ctx.Err() == nil {
					time.Sleep(50 * time.Millisecond)
				}
				msg, err := reader.FetchMessage(ctx)
				if err != nil {
					if ctx.Err() != nil {
						fetching = false // shutdown
						continue
					}
					statKafkaErrors.Add(1)
					fmt.Printf("[worker-%d] Kafka read error: %v\n", workerID, err)
					time.Sleep(time.Second)
					continue
				}
				p.processMessage(msg, tracker.Track(msg))
			}
			fetchWG.Done()
			<-drained // the writer has inserted or spooled everything it held
			close(commitStop)
			<-commitDone
			commit()
		}(i)
	}

	// Custom-parser control-topic tail. The Node engine publishes the FULL
	// active custom-parser set to this compacted topic on refresh; each message
	// atomically replaces the compiled set used by parser.ParseWithTenant.
	// Reading partition 0 from the FIRST offset means a fresh processor reaches
	// current state from the compacted head without waiting for the next
	// publication. No consumer group: every processor instance needs the state.
	if cfg.CustomParsersTopic != "" {
		go func() {
			for ctx.Err() == nil {
				reader := kafka.NewReader(customParsersReaderConfig(cfg, dialer))
				for {
					msg, err := reader.ReadMessage(ctx)
					if err != nil {
						break // topic may not exist yet — back off and re-dial
					}
					loaded, skipped, perr := parser.SetCustomParsersFromJSON(msg.Value)
					if perr != nil {
						fmt.Printf("[custom-parsers] bad control message ignored: %v\n", perr)
						continue
					}
					fmt.Printf("[custom-parsers] active set replaced: %d loaded, %d skipped (RE2-incompatible)\n", loaded, skipped)
				}
				reader.Close()
				if ctx.Err() == nil {
					time.Sleep(10 * time.Second)
				}
			}
		}()
	}

	// Stats reporter goroutine
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		var lastCount int64
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				now := statProcessed.Load()
				eps := float64(now-lastCount) / 10.0
				lastCount = now
				stats := chWriter.Stats()
				fmt.Printf("[stats] processed=%d detected=%d errors=%d punted=%d EPS=%.0f ch_inserted=%d ch_dropped=%d\n",
					now, statDetected.Load(), statErrors.Load(), statPunted.Load(), eps,
					stats["inserted"], stats["dropped"],
				)
			}
		}
	}()

	// Health check HTTP server. This is the ONLY raw TCP listener in the process
	// (ingest is via Kafka), so it is the sole surface an attacker can open TCP
	// connections to directly — it MUST carry read/idle timeouts. A bare
	// http.ListenAndServe builds a server with ZERO timeouts, and net/http spawns one
	// goroutine per accepted connection, so a Slowloris client (headers a byte at a
	// time, or a request line that never completes) pins a blocked goroutine + fd
	// indefinitely; enough of them exhaust the fd RLIMIT and then the Kafka readers and
	// ClickHouse pool can't open sockets → full ingest DoS from the liveness endpoint.
	// newHealthServer sets ReadHeaderTimeout (the key Slowloris guard) + friends; a
	// private mux avoids DefaultServeMux global-registration foot-guns; and the
	// ListenAndServe error is surfaced instead of swallowed (a bind failure no longer
	// leaves the process "healthy" with no health server).
	go func() {
		mux := http.NewServeMux()
		// Liveness that reflects the pipeline, not just the process. The old
		// handler returned a literal "ok": with ClickHouse down for an hour every
		// batch was dropped after its retry ladder, Kafka offsets advanced, and
		// the probe stayed green — no restart, no alert, an hour of logs gone.
		// Degraded (HTTP 503) when rows were dropped in the last five minutes,
		// or when the writer has inserted nothing for five minutes while it has
		// processed records; Kafka read errors are counted and reported.
		var healthMu sync.Mutex
		var prevDropped int64
		var lastDropAt time.Time
		mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
			uptime := time.Since(startTime).Seconds()
			stats := chWriter.Stats()
			cpLoaded, cpSkipped, cpVersion := parser.CustomParserStats()
			now := time.Now()
			healthMu.Lock()
			if d := stats["dropped"]; d > prevDropped {
				prevDropped = d
				lastDropAt = now
			}
			recentDrop := !lastDropAt.IsZero() && now.Sub(lastDropAt) < 5*time.Minute
			healthMu.Unlock()
			// Stalled = rows are WAITING and nothing has flushed for 5 minutes
			// (writerStalled) — measured from the later of the last insert and
			// the moment the oldest waiting row began to wait, so a first insert
			// that never completes is a stall too (AGT-17).
			stalled := writerStalled(stats, now)
			status := "ok"
			if recentDrop || stalled {
				status = "degraded"
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			json.NewEncoder(w).Encode(map[string]any{
				"status":                   status,
				"degraded_reason":          map[string]bool{"recent_drops": recentDrop, "writer_stalled": stalled},
				"kafka_read_errors":        statKafkaErrors.Load(),
				"skipped_empty":            statSkipped.Load(),
				"detection_publish_errors": statDetectionPublishErrors.Load(),
				"detections_pending":       statDetectionsPending.Load(),
				"spooled":                  stats["spooled"],
				"spool_replayed":           stats["spool_replayed"],
				"spool_dropped":            stats["spool_dropped"],
				"uncommitted_dropped_rows": stats["unacked"],
				"kafka_commit_errors":      statCommitErrors.Load(),
				"uptime_sec":               uptime,
				"processed":                statProcessed.Load(),
				"detected":                 statDetected.Load(),
				"errors":                   statErrors.Load(),
				"ch_inserted":              stats["inserted"],
				"ch_dropped":               stats["dropped"],
				"custom_parsers": map[string]any{
					"loaded":  cpLoaded,
					"skipped": cpSkipped,
					"version": cpVersion,
				},
			})
		})
		srv := newHealthServer(":8090", mux)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "health server exited: %v\n", err)
		}
	}()

	// Graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh

	fmt.Println("Shutting down...")
	cancel()
	fetchWG.Wait()   // every worker has stopped fetching
	chWriter.Close() // insert (or spool) everything buffered; acks fire
	// One last try for detections still waiting. Whatever is left keeps its
	// offset uncommitted, so its line is redelivered to the next start.
	if left := outbox.Flush(); left > 0 {
		fmt.Printf("%d detection(s) could not be published before shutdown; their lines will be redelivered.\n", left)
	}
	close(drained)
	wg.Wait() // final commits, readers closed
	fmt.Printf("Done. Total processed: %d, detected: %d\n", statProcessed.Load(), statDetected.Load())
}

func nonEmpty(s string) []string {
	if s == "" {
		return []string{}
	}
	return []string{s}
}

// newHealthServer builds the liveness HTTP server with explicit timeouts.
// ReadHeaderTimeout closes the Slowloris vector (a client that never finishes the
// request headers can't hold a goroutine/fd forever); IdleTimeout bounds kept-alive
// idle connections; Read/WriteTimeout bound a full request. Extracted so the timeout
// configuration is unit-testable (a zero ReadHeaderTimeout is the bug this guards).
func newHealthServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// maxUncommittedPerWorker bounds the messages one worker holds fetched but not
// yet behind a commit point (AGT-08).
const maxUncommittedPerWorker = 200_000

// writerStalled: rows are waiting and nothing has been inserted for five
// minutes. The clock starts at the later of the last successful insert and
// the moment the oldest waiting row started to wait (pending_since_unix) — the
// old test required last_flush_unix > 0, so a first-ever insert that hung was
// never a stall (AGT-17). An idle writer (nothing in flight) is never stalled.
func writerStalled(stats map[string]int64, now time.Time) bool {
	if stats["inflight"] <= 0 {
		return false
	}
	ref := stats["last_flush_unix"]
	if ps := stats["pending_since_unix"]; ps > ref {
		ref = ps
	}
	if ref <= 0 {
		return false
	}
	return now.Sub(time.Unix(ref, 0)) > 5*time.Minute
}

// customParsersReaderConfig is the control-topic reader. It dials with the
// SAME dialer as the raw-logs readers — KAFKA_SSL / KAFKA_SASL_* — which it
// used to omit, so on a TLS/SASL broker the custom-parser set never loaded
// (AGT-10).
func customParsersReaderConfig(cfg *config.Config, dialer *kafka.Dialer) kafka.ReaderConfig {
	return kafka.ReaderConfig{
		Brokers:     cfg.KafkaBrokers,
		Topic:       cfg.CustomParsersTopic,
		Partition:   0,
		MinBytes:    1,
		MaxBytes:    10 * 1024 * 1024,
		StartOffset: kafka.FirstOffset,
		Dialer:      dialer,
	}
}

// startOffsetFor maps the KAFKA_START_OFFSET setting to kafka-go's constants.
func startOffsetFor(v string) int64 {
	if v == "latest" {
		return kafka.LastOffset
	}
	return kafka.FirstOffset
}

// kafkaDialer builds the reader dialer (and the producer's transport settings)
// from KAFKA_SSL / KAFKA_SASL_* — the same names the Node client honours. With
// none set the lane is plaintext and unauthenticated, as before.
func kafkaDialer(cfg *config.Config) (*kafka.Dialer, error) {
	d := &kafka.Dialer{Timeout: 10 * time.Second, DualStack: true}
	if cfg.KafkaSSL {
		d.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if cfg.KafkaSASLUser != "" {
		switch cfg.KafkaSASLMechanism {
		case "plain":
			d.SASLMechanism = plain.Mechanism{Username: cfg.KafkaSASLUser, Password: cfg.KafkaSASLPassword}
		case "scram-sha-256":
			m, err := scram.Mechanism(scram.SHA256, cfg.KafkaSASLUser, cfg.KafkaSASLPassword)
			if err != nil {
				return nil, err
			}
			d.SASLMechanism = m
		case "scram-sha-512":
			m, err := scram.Mechanism(scram.SHA512, cfg.KafkaSASLUser, cfg.KafkaSASLPassword)
			if err != nil {
				return nil, err
			}
			d.SASLMechanism = m
		default:
			return nil, fmt.Errorf("unsupported KAFKA_SASL_MECHANISM %q (plain, scram-sha-256, scram-sha-512)", cfg.KafkaSASLMechanism)
		}
	}
	return d, nil
}
