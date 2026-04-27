package config

import (
	"os"
	"strconv"
	"strings"
)

type Config struct {
	KafkaBrokers    []string
	KafkaGroupID    string
	ClickHouseURL   string
	ClickHouseUser  string
	ClickHousePass  string
	ClickHouseDB    string
	OllamaURL       string
	OllamaModel     string
	WorkerCount     int
	BatchSize       int
	BatchFlushMs    int
	AIBatchSize     int
	AISampleRate    float64
	LogLevel        string
}

func Load() *Config {
	brokers := os.Getenv("KAFKA_BROKERS")
	if brokers == "" {
		brokers = "localhost:9092"
	}
	workerCount, _ := strconv.Atoi(getEnvDefault("PROCESSOR_WORKERS", "8"))
	batchSize, _   := strconv.Atoi(getEnvDefault("PROCESSOR_BATCH_SIZE", "5000"))
	batchFlushMs, _ := strconv.Atoi(getEnvDefault("PROCESSOR_BATCH_FLUSH_MS", "100"))
	aiBatchSize, _ := strconv.Atoi(getEnvDefault("AI_BATCH_SIZE", "200"))
	aiSampleRate, _ := strconv.ParseFloat(getEnvDefault("AI_SAMPLE_RATE", "0.05"), 64)

	return &Config{
		KafkaBrokers:   strings.Split(brokers, ","),
		KafkaGroupID:   getEnvDefault("KAFKA_GROUP_ID", "exsiem-processor"),
		ClickHouseURL:  getEnvDefault("CLICKHOUSE_URL", "clickhouse://localhost:9000"),
		ClickHouseUser: getEnvDefault("CLICKHOUSE_USER", "default"),
		ClickHousePass: getEnvDefault("CLICKHOUSE_PASSWORD", ""),
		ClickHouseDB:   getEnvDefault("CLICKHOUSE_DB", "exsiem"),
		OllamaURL:      getEnvDefault("OLLAMA_BASE_URL", "http://localhost:11434"),
		OllamaModel:    getEnvDefault("OLLAMA_CLASSIFIER_MODEL", "llama3.2:3b"),
		WorkerCount:    workerCount,
		BatchSize:      batchSize,
		BatchFlushMs:   batchFlushMs,
		AIBatchSize:    aiBatchSize,
		AISampleRate:   aiSampleRate,
		LogLevel:       getEnvDefault("LOG_LEVEL", "info"),
	}
}

func getEnvDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
