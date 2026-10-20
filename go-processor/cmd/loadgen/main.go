// Command loadgen drives the petabyte-scale benchmark harness
// (bench/pb-harness). It generates a deterministic, corpus-shaped mix of
// synthetic log lines — weighted like real deployments (firewall kv/CSV,
// Cisco syslog, Linux auth, JSON, CEF, plus a punt-exercising raw slice) —
// and either:
//
//	-mode=parse   runs them through parser.Parse() in-process across
//	              -workers goroutines: the parse-lane EPS/node number.
//	              Runs anywhere, no dependencies.
//	-mode=kafka   produces them to -topic at a -eps target for -duration:
//	              the front door of the full firehose benchmark
//	              (Kafka → processor → ClickHouse), measured by measure.sh.
//
// Every generated line is COUNTED (atomic) and the final summary is printed
// as JSON — measure.sh verifies ClickHouse received exactly that many rows.
// Zero-drop is a checked claim, never an assumption.
//
// Determinism: -seed fixes the sequence so runs are reproducible; timestamps
// are the only varying component (they are the measurement).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/segmentio/kafka-go"

	"github.com/ExSIEM/ExSIEM-fixed/go-processor/internal/parser"
)

type lineGen func(r *rand.Rand, i int) string

// Traffic mix modeled on real SIEM deployments: firewalls and auth dominate.
var mix = []struct {
	weight int
	gen    lineGen
}{
	{30, func(r *rand.Rand, i int) string { // FortiGate kv
		return fmt.Sprintf(`date=2026-07-22 time=10:%02d:%02d devname="FGT-%d" devid="FGT100F%06d" logid="0000000013" type="traffic" subtype="forward" srcip=10.%d.%d.%d dstip=8.8.%d.%d dstport=%d proto=6 action=%s policyname=pol-%d`,
			i/60%60, i%60, r.Intn(8), r.Intn(999999), r.Intn(250), r.Intn(250), r.Intn(250)+1, r.Intn(8), r.Intn(8)+1, []int{443, 53, 80, 8443, 22}[r.Intn(5)], []string{"accept", "deny"}[r.Intn(2)], r.Intn(200))
	}},
	{20, func(r *rand.Rand, i int) string { // Cisco ASA connection
		return fmt.Sprintf(`%%ASA-6-302013: Built outbound TCP connection %d for outside:203.0.113.%d/%d (203.0.113.%d/%d) to inside:10.1.%d.%d/%d (10.1.%d.%d/%d)`,
			i, r.Intn(250)+1, 40000+r.Intn(20000), r.Intn(250)+1, 40000+r.Intn(20000), r.Intn(250), r.Intn(250)+1, []int{443, 22, 3389, 445}[r.Intn(4)], r.Intn(250), r.Intn(250)+1, 443)
	}},
	{15, func(r *rand.Rand, i int) string { // Linux auth
		return fmt.Sprintf(`Jul 22 10:%02d:%02d bastion-%d sshd[%d]: Failed password for invalid user svc%d from 198.51.100.%d port %d ssh2`,
			i/60%60, i%60, r.Intn(4), 1000+r.Intn(9000), r.Intn(500), r.Intn(250)+1, 30000+r.Intn(30000))
	}},
	{10, func(r *rand.Rand, i int) string { // Palo Alto TRAFFIC CSV
		return fmt.Sprintf(`1,2026/07/22 10:00:00,0132010%05d,TRAFFIC,end,2561,2026/07/22 10:00:00,10.2.%d.%d,8.8.8.8,0.0.0.0,0.0.0.0,rule%d,corp\user%d,,dns,vsys1,trust,untrust,e1/2,e1/1,fwd,2026/07/22 10:00:00,%d,1,%d,53,0,0,0x19,udp,allow,196,98,98,2,2026/07/22 10:00:00,0,any,0`,
			r.Intn(99999), r.Intn(250), r.Intn(250)+1, r.Intn(50), r.Intn(500), 50000+r.Intn(9999), 50000+r.Intn(9999))
	}},
	{10, func(r *rand.Rand, i int) string { // JSON app event
		return fmt.Sprintf(`{"timestamp":"2026-07-22T10:00:%02dZ","level":"%s","service":"api-%d","message":"request completed","status":%d,"src_ip":"10.9.%d.%d","user":"app%d"}`,
			i%60, []string{"info", "warn", "error"}[r.Intn(3)], r.Intn(12), []int{200, 401, 500}[r.Intn(3)], r.Intn(250), r.Intn(250)+1, r.Intn(300))
	}},
	{5, func(r *rand.Rand, i int) string { // syslog-headered CEF
		return fmt.Sprintf(`<134>Jul 22 10:00:00 sec-gw-%d CEF:0|ExampleVendor|NGAV|3.1|%d|Malware blocked|8|src=172.16.%d.%d dst=10.0.%d.%d dpt=445 suser=host%d`,
			r.Intn(4), 100+r.Intn(50), r.Intn(250), r.Intn(250)+1, r.Intn(250), r.Intn(250)+1, r.Intn(900))
	}},
	{10, func(r *rand.Rand, i int) string { // long-tail-ish lines that PUNT
		return fmt.Sprintf(`obscure-appliance-%d event=%d detail "no recognizable vendor format here" ref-%d`,
			r.Intn(30), i, r.Intn(100000))
	}},
}

func pickGen(r *rand.Rand) lineGen {
	total := 0
	for _, m := range mix {
		total += m.weight
	}
	n := r.Intn(total)
	for _, m := range mix {
		if n < m.weight {
			return m.gen
		}
		n -= m.weight
	}
	return mix[0].gen
}

func main() {
	mode := flag.String("mode", "parse", "parse | kafka")
	workers := flag.Int("workers", 4, "concurrent generator/parser goroutines")
	duration := flag.Duration("duration", 10*time.Second, "how long to run")
	eps := flag.Int("eps", 0, "kafka mode: target events/sec (0 = unthrottled)")
	brokers := flag.String("brokers", "redpanda:9092", "kafka mode: broker list")
	topic := flag.String("topic", "exsiem.raw-logs", "kafka mode: topic")
	tenant := flag.String("tenant", "bench", "tenantId stamped on kafka messages")
	seed := flag.Int64("seed", 42, "deterministic line-sequence seed")
	flag.Parse()
	// B42 (bundle-040 candidate, verified): -workers=0 reached `*eps / *workers`
	// as an integer division by zero — panic before any work. Clamp to 1.
	if *workers < 1 {
		*workers = 1
	}

	var produced, parseErrors atomic.Int64
	deadline := time.Now().Add(*duration)
	start := time.Now()

	switch *mode {
	case "parse":
		var wg sync.WaitGroup
		for w := 0; w < *workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				r := rand.New(rand.NewSource(*seed + int64(w)))
				for i := 0; time.Now().Before(deadline); i++ {
					p := parser.Parse(pickGen(r)(r, i))
					if p == nil {
						parseErrors.Add(1)
					}
					produced.Add(1)
				}
			}(w)
		}
		wg.Wait()

	case "kafka":
		writer := &kafka.Writer{
			Addr: kafka.TCP(strings.Split(*brokers, ",")...), Topic: *topic,
			Balancer: &kafka.Hash{}, BatchSize: 1000, BatchTimeout: 20 * time.Millisecond,
			RequiredAcks: kafka.RequireOne, AllowAutoTopicCreation: true, Async: false,
		}
		defer writer.Close()
		var wg sync.WaitGroup
		perWorkerEPS := 0
		if *eps > 0 {
			perWorkerEPS = *eps / *workers
		}
		for w := 0; w < *workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				r := rand.New(rand.NewSource(*seed + int64(w)))
				batch := make([]kafka.Message, 0, 500)
				sent := 0
				wStart := time.Now()
				for i := 0; time.Now().Before(deadline); i++ {
					msg, _ := json.Marshal(map[string]string{
						"tenantId": *tenant, "line": pickGen(r)(r, i),
						"receivedAt": time.Now().UTC().Format(time.RFC3339Nano), "ingestSource": "bench",
					})
					batch = append(batch, kafka.Message{Value: msg})
					if len(batch) == cap(batch) {
						if err := writer.WriteMessages(context.Background(), batch...); err != nil {
							// A produce error means those events were NOT accepted —
							// do not count them. Zero-drop accounting stays honest.
							parseErrors.Add(int64(len(batch)))
						} else {
							produced.Add(int64(len(batch)))
							sent += len(batch)
						}
						batch = batch[:0]
						if perWorkerEPS > 0 { // pace to the target
							ahead := float64(sent)/float64(perWorkerEPS) - time.Since(wStart).Seconds()
							if ahead > 0 {
								time.Sleep(time.Duration(ahead * float64(time.Second)))
							}
						}
					}
				}
				if len(batch) > 0 {
					if err := writer.WriteMessages(context.Background(), batch...); err != nil {
						parseErrors.Add(int64(len(batch)))
					} else {
						produced.Add(int64(len(batch)))
					}
				}
			}(w)
		}
		wg.Wait()

	default:
		fmt.Fprintln(os.Stderr, "unknown -mode:", *mode)
		os.Exit(2)
	}

	elapsed := time.Since(start).Seconds()
	summary := map[string]any{
		"mode": *mode, "workers": *workers, "seed": *seed,
		"produced": produced.Load(), "errors": parseErrors.Load(),
		"elapsedSec": elapsed, "eps": float64(produced.Load()) / elapsed,
	}
	out, _ := json.Marshal(summary)
	fmt.Println(string(out))
}
