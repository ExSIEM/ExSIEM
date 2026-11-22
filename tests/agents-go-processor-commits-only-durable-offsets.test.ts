/** ExSIEM — release regression test. */
/**
 * The Go firehose (go-processor/) commits a Kafka offset only after the rows
 * up to it are durable, has a spool it can actually write, dials every reader
 * the same way, keeps credentials out of its banner, and sees a first insert
 * that hangs (2.1402.0 audit AGT-08, AGT-09, AGT-10, AGT-11, AGT-17).
 *
 * WHAT WAS WRONG.
 *   AGT-08  reader.ReadMessage with CommitInterval: 1s — kafka-go queues the
 *           commit when ReadMessage returns, before the row is even parsed. A
 *           crash with rows buffered, queued or retrying lost them; the spool
 *           only sees a batch after its retries fail.
 *   AGT-09  The image ran as user exsiem with no writable spool directory; the
 *           relative default resolved to "/", MkdirAll failed, and the writer
 *           ran with the spool silently disabled.
 *   AGT-10  The custom-parser control reader omitted the TLS/SASL Dialer.
 *   AGT-11  The startup banner printed CLICKHOUSE_URL verbatim (user:pass@).
 *   AGT-17  /health's stall test required last_flush_unix > 0, so a first-ever
 *           insert that never completed was never a stall.
 *
 * WHAT THIS PINS. The behaviour is proven by Go tests (go-processor/
 * offsets_test.go, internal/writer/durable_ack_test.go), which this gate RUNS
 * when a Go toolchain is available (EXSIEM_GO_WRAPPER may name a wrapper
 * taking <module-dir> <go args…>), and the wiring that a unit test cannot see
 * is pinned here from source.
 */
import { readFileSync, existsSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { spawnSync } from "child_process";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const GP = join(ROOT, "go-processor");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const main = read("go-processor/main.go");
const writer = read("go-processor/internal/writer/clickhouse.go");
const docker = read("go-processor/Dockerfile");
/** The body of the raw-logs worker goroutine: from its NewReader to the custom-parser block. */
const workerStart = main.indexOf('Topic:    "exsiem.raw-logs"') >= 0 ? main.indexOf('Topic:    "exsiem.raw-logs"') : main.indexOf('"exsiem.raw-logs"');
const worker = main.slice(workerStart - 400, main.indexOf("Custom-parser control-topic tail"));

console.log("\n1. AGT-08: offsets are committed only behind durable rows");
ok(worker.includes("reader.FetchMessage(ctx)") && !worker.includes("ReadMessage("), "the raw-logs loop fetches without auto-commit (FetchMessage, never ReadMessage)");
ok(!/CommitInterval\s*:/.test(worker.replace(/\/\/[^\n]*/g, "")), "the raw-logs reader has no CommitInterval (nothing is committed on a timer)");
ok(/p\.processMessage\(msg, tracker\.Track\(msg\)\)/.test(worker), "every fetched message is registered with the offset tracker");
ok(/reader\.CommitMessages\(cctx, msgs\.\.\.\)/.test(worker) && /msgs := tracker\.Commit\(\)/.test(worker), "only the tracker's contiguous done prefix is committed");
ok(/p\.chWriter\.WriteAcked\(row, writer\.Ack\(rowDone\)\)/.test(main) && /rowDone := done\b/.test(main) && !/p\.chWriter\.Write\(row\)/.test(main), "a stored row's offset is acked by the writer, not on hand-off");
ok(/rowDone, detectionDone = bothDone\(done\)/.test(main) && /p\.publishDetection\(detection, detectionDone\)/.test(main),
  "…and when the line raised a detection, only once the detection is published as well (go-processor/detections_test.go drives it)");
ok(/fetchWG\.Wait\(\)[\s\S]{0,200}chWriter\.Close\(\)[\s\S]{0,500}outbox\.Flush\(\)[\s\S]{0,300}close\(drained\)[\s\S]{0,80}wg\.Wait\(\)/.test(main),
  "shutdown drains the writer, makes a last attempt at the waiting detections, and only then makes the final commit");
ok(/if w\.spill\(rows, err\) \{\s*runAcks\(acks\)/.test(writer) && /w\.unacked\.Add/.test(writer), "spooled rows are acked; dropped rows are not");
ok(/func writeFileSync[\s\S]{0,400}f\.Sync\(\)/.test(writer) && /syncDir\(w\.spoolDir\)/.test(writer), "the spool file and its directory are fsynced before the rows count as durable");

console.log("\n2. AGT-09: the image has a spool it can write, and the writer refuses to run without one");
ok(/ENV PROCESSOR_SPOOL_DIR=\/var\/lib\/exsiem-processor\/spool/.test(docker), "the image sets an absolute PROCESSOR_SPOOL_DIR");
ok(/chown -R exsiem:exsiem \/var\/lib\/exsiem-processor/.test(docker) && docker.indexOf("chown -R exsiem") < docker.indexOf("USER exsiem"), "owned by the non-root user, before USER");
ok(/VOLUME \["\/var\/lib\/exsiem-processor\/spool"\]/.test(docker), "declared a volume");
ok(/if dir := spoolDirFromEnv\(\); dir != "" \{\s*if err := CheckSpoolDir\(dir\); err != nil \{[\s\S]{0,120}return nil, fmt\.Errorf/.test(writer), "NewBatchWriter fails startup when the spool directory is unusable");
ok(/processor-spool:\/var\/lib\/exsiem-processor\/spool/.test(read("bench/pb-harness/docker-compose.yml")), "the bench compose mounts a named volume there");

console.log("\n3. AGT-10 / AGT-11 / AGT-17 wiring");
ok(/kafka\.NewReader\(customParsersReaderConfig\(cfg, dialer\)\)/.test(main) && /func customParsersReaderConfig[\s\S]{0,400}Dialer:\s+dialer/.test(main), "the custom-parser reader uses the configured dialer");
ok(/writer\.RedactDSN\(cfg\.ClickHouseURL\)/.test(main) && !/Printf\([^\n]*cfg\.ClickHouseURL\)/.test(main.replace(/writer\.RedactDSN\(cfg\.ClickHouseURL\)/g, "")), "the banner prints the redacted DSN, never the raw one");
ok(/stalled := writerStalled\(stats, now\)/.test(main) && !/stats\["last_flush_unix"\] > 0 &&/.test(main), "/health uses writerStalled (no last_flush_unix > 0 precondition)");
ok(/"pending_since_unix":/.test(writer), "the writer exposes when its oldest waiting row began to wait");

console.log("\n4. the Go tests that prove the behaviour");
const wrapper = process.env.EXSIEM_GO_WRAPPER;
const goAvailable = wrapper ? existsSync(wrapper) : spawnSync("go", ["version"], { encoding: "utf8" }).status === 0;
if (!goAvailable) {
  console.log("  - Go toolchain not available here: the Go tests run in ci.yml's go-processor job (go test ./...).");
} else {
  const go = (dir: string, args: string[]) => wrapper
    ? spawnSync(wrapper, [dir, ...args], { encoding: "utf8", timeout: 600000 })
    : spawnSync("go", args, { cwd: dir, encoding: "utf8", timeout: 600000 });
  const a = go(GP, ["test", "-count=1", "-run", "TestOffsetTracker|TestWriterStalled|TestCustomParsersReader|TestOffsetWaitsForTheDetection|TestALineWithNoDetection|TestHeldDetections|TestBothDone", "."]);
  ok(a.status === 0 && /^ok\s/m.test(a.stdout), `go test (main): offset tracker, detection outbox, stall, dialer${a.status === 0 ? "" : `\n${a.stdout}${a.stderr}`}`);
  const b = go(GP, ["test", "-count=1", "-run", "TestAcksOnlyDurableRows|TestWriteAckedCarriesAcks|TestPendingSince|TestCheckSpoolDir|TestRedactDSN", "./internal/writer/"]);
  ok(b.status === 0 && /^ok\s/m.test(b.stdout), `go test (writer): durable acks, spool check, DSN redaction${b.status === 0 ? "" : `\n${b.stdout}${b.stderr}`}`);
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
