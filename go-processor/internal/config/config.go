package config

import (
	"os"
	"runtime"
	"strconv"
	"strings"
)

type Config struct {
	KafkaBrokers   []string
	KafkaGroupID   string
	ClickHouseURL  string
	ClickHouseUser string
	ClickHousePass string
	ClickHouseDB   string
	OllamaURL      string
	OllamaModel    string
	WorkerCount    int
	BatchSize      int
	BatchFlushMs   int
	// Flushers is the number of concurrent ClickHouse insert goroutines in
	// the batch writer (PROCESSOR_FLUSHERS). See Load for the sizing formula.
	Flushers     int
	AIBatchSize  int
	AISampleRate float64
	LogLevel     string
	// PuntTopic, when non-empty, enables the fidelity-preserving punt lane:
	// lines this processor's format parsers cannot claim (ParserUsed=="raw")
	// are forwarded to this Kafka topic for the Node side's full vendor chain
	// (3,864 parsers + custom parsers + AI promotion) instead of being stored
	// as raw. Empty (default) keeps the historical store-raw behavior.
	PuntTopic string
	// CustomParsersTopic is the compacted control topic carrying the full
	// active custom-parser set (published by the Node engine on refresh).
	// The processor tails it and executes those parsers BEFORE the built-in
	// chain, so tenant custom parsers apply on this lane too. Set to "" to
	// disable (CUSTOM_PARSERS_TOPIC=off also disables).
	CustomParsersTopic string
	// Transport security for the Kafka lane — the same env names the Node
	// client honours (KAFKA_SSL, KAFKA_SASL_USERNAME/PASSWORD/MECHANISM). With
	// none set both readers and the producer are plaintext and unauthenticated.
	KafkaSSL           bool
	KafkaSASLMechanism string
	KafkaSASLUser      string
	KafkaSASLPassword  string
	// KafkaStartOffset is where a consumer group with NO committed offset starts:
	// "earliest" (default — a first deploy or an expired group processes the
	// backlog) or "latest" (skip it, the pre-round-five behaviour).
	KafkaStartOffset string
}

func Load() *Config {
	brokers := os.Getenv("KAFKA_BROKERS")
	if brokers == "" {
		brokers = "localhost:9092"
	}
	// Clamp to sane minimums. A discarded parse error previously let a malformed
	// PROCESSOR_WORKERS (e.g. "eight", "0", "-1") yield 0 workers — main.go then
	// starts no consumers, the processor reports healthy, and ingests nothing.
	//
	// Default is the machine's CPU count, not a hardcoded 8: on a 2-vCPU box 8
	// workers just thrash the scheduler (each worker also owns a Kafka reader
	// with its own fetch buffers), and on a 16-core box 8 leaves half the
	// machine idle. GOMAXPROCS-aware so container CPU limits are respected when
	// the runtime knows about them.
	workerCount := atoiClamp(getEnvDefault("PROCESSOR_WORKERS", strconv.Itoa(runtime.GOMAXPROCS(0))), 1)
	batchSize := atoiClamp(getEnvDefault("PROCESSOR_BATCH_SIZE", "5000"), 1)
	batchFlushMs := atoiClamp(getEnvDefault("PROCESSOR_BATCH_FLUSH_MS", "100"), 1)
	// Sustained writer throughput ≈ Flushers × BatchSize ÷ insert-latency
	// (each durable insert waits for the server-side async flush,
	// wait_for_async_insert=1). The default (2 × 5000 rows ÷ ~50ms) clears
	// ~200K EPS against a local ClickHouse; for a 500K+ EPS box raise
	// PROCESSOR_FLUSHERS and/or PROCESSOR_BATCH_SIZE. Memory is bounded at
	// ~(3×Flushers + 1) × BatchSize rows resident worst case.
	flushers := atoiClamp(getEnvDefault("PROCESSOR_FLUSHERS", "2"), 1)
	aiBatchSize := atoiClamp(getEnvDefault("AI_BATCH_SIZE", "200"), 1)
	aiSampleRate, _ := strconv.ParseFloat(getEnvDefault("AI_SAMPLE_RATE", "0.05"), 64)

	return &Config{
		KafkaBrokers:       strings.Split(brokers, ","),
		KafkaGroupID:       getEnvDefault("KAFKA_GROUP_ID", "exsiem-processor"),
		ClickHouseURL:      getEnvDefault("CLICKHOUSE_URL", "clickhouse://localhost:9000"),
		ClickHouseUser:     getEnvDefault("CLICKHOUSE_USER", "default"),
		ClickHousePass:     getEnvDefault("CLICKHOUSE_PASSWORD", ""),
		ClickHouseDB:       getEnvDefault("CLICKHOUSE_DB", "exsiem"),
		OllamaURL:          getEnvDefault("OLLAMA_BASE_URL", "http://localhost:11434"),
		OllamaModel:        getEnvDefault("OLLAMA_CLASSIFIER_MODEL", "llama3.2:3b"),
		WorkerCount:        workerCount,
		BatchSize:          batchSize,
		BatchFlushMs:       batchFlushMs,
		Flushers:           flushers,
		AIBatchSize:        aiBatchSize,
		AISampleRate:       aiSampleRate,
		LogLevel:           getEnvDefault("LOG_LEVEL", "info"),
		PuntTopic:          os.Getenv("PUNT_TOPIC"),
		KafkaSSL:           strings.EqualFold(os.Getenv("KAFKA_SSL"), "true"),
		KafkaSASLMechanism: strings.ToLower(getEnvDefault("KAFKA_SASL_MECHANISM", "scram-sha-256")),
		KafkaSASLUser:      os.Getenv("KAFKA_SASL_USERNAME"),
		KafkaSASLPassword:  os.Getenv("KAFKA_SASL_PASSWORD"),
		KafkaStartOffset:   strings.ToLower(getEnvDefault("KAFKA_START_OFFSET", "earliest")),
		CustomParsersTopic: func() string {
			t := getEnvDefault("CUSTOM_PARSERS_TOPIC", "exsiem.custom-parsers")
			if strings.EqualFold(t, "off") {
				return ""
			}
			return t
		}(),
	}
}

// atoiClamp parses s as an int and returns it, or min if it is unparseable or
// below min. Prevents a malformed env var from disabling the processor.
func atoiClamp(s string, min int) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < min {
		return min
	}
	return n
}

func getEnvDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
