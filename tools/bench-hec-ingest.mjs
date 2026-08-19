/**
 * HTTP load generator for the universal HEC collector — measures live
 * end-to-end ingest (auth → body classification → gate → parser universe →
 * batch writer) against a RUNNING ExSIEM instance, not a microbenchmark.
 *
 * Modes exercise each ingestion lane the collector serves:
 *   envelope   — Splunk HEC JSON envelopes, newline-concatenated, to /event
 *   bare-json  — NDJSON objects with no `event` wrapper (webhook shape)
 *   pan-raw    — PAN-OS CSV batches (TRAFFIC/THREAT/CONFIG/AUTH mix) to /raw
 *   pan-event  — the same CSV batches to /event (line-lane fallback)
 *   pan-single — one CSV event per request: a Panorama/PAN-OS HTTP server
 *                profile's actual wire pattern (it does not batch), so this
 *                mode measures the per-request ceiling, auth lookup included
 *
 * Usage:
 *   node tools/bench-hec-ingest.mjs <mode> [concurrency] [durationSec] [batchSize]
 * Env:
 *   BENCH_HOST  (default localhost)
 *   BENCH_PORT  (default 5000)
 *   BENCH_TOKEN (required — an API key with write:logs, or an agent token)
 *
 * Reading the numbers: eventsPerSec is full-pipeline processing. "dropped"
 * counts the gate's policy verdicts (dedup on repeated parsed messages,
 * low-score, per-source rate tiers) — drops still pay the parse cost, so they
 * belong in the throughput figure. Raise SOURCE_RATE_WARN/FLOOD/BLOCK on the
 * server when measuring capacity rather than policy. 2026-08 reference on a
 * 4 vCPU VM (tsx runtime, PG local, ClickHouse/Kafka off): ~1,100 events/sec
 * per worker on 100-line CSV batches, ~250 req/sec per worker single-event.
 *
 * #StumpIndustriesLLC;)
 */
import http from "http";

const [mode, C = "8", DUR = "12", BATCH = "100"] = process.argv.slice(2);
const MODES = ["envelope", "bare-json", "pan-raw", "pan-event", "pan-single"];
if (!MODES.includes(mode)) {
  console.error(`usage: bench-hec-ingest.mjs <${MODES.join("|")}> [concurrency] [durationSec] [batchSize]`);
  process.exit(2);
}
const TOK = process.env.BENCH_TOKEN;
if (!TOK) { console.error("BENCH_TOKEN must be set (API key with write:logs, or an agent token)"); process.exit(2); }
const HOST = process.env.BENCH_HOST || "localhost";
const PORT = parseInt(process.env.BENCH_PORT || "5000", 10);
const conc = parseInt(C), durMs = parseInt(DUR) * 1000, batch = parseInt(BATCH);
const agent = new http.Agent({ keepAlive: true, maxSockets: conc * 2 });

const panLine = (i) =>
  `1,2026/07/02 10:15:42,013201001234,TRAFFIC,end,2561,2026/07/02 10:15:42,192.168.${(i >> 8) % 250}.${i % 250},203.0.113.20,10.0.0.1,203.0.113.20,Allow-Web,,,ssl,vsys1,Trust,Untrust,ae1.10,ae2,LF,2026/07/02 10:15:42,${100000 + i},1,52344,443,45231,443,0x400000,tcp,allow,8452,4123,4329,42,2026/07/02 10:14:20,15,cii,0,${7233990000 + i},0x0,rng,US,0,21,21,tcp-fin,0,0,0,0,,PA-3220,from-policy`;
const panMixed = (i) => {
  const t = i % 4;
  if (t === 0) return panLine(i);
  if (t === 1) return `1,2026/08/18 09:14:02,013201001234,AUTHENTICATION,auth-fail,0,2026/08/18 09:14:02,vsys1,203.0.113.${i % 250},user${i % 500},user${i % 500},GP-Auth,pol,1,failure,LDAP,0x0`;
  if (t === 2) return `1,2026/08/18 09:12:44,013201001234,CONFIG,0,0,2026/08/18 09:12:44,10.0.9.${i % 250},vsys1,edit,admin${i % 100},Web,Succeeded,/config/x${i}`;
  return `1,2026/08/01 10:00:00,007200001056,THREAT,vulnerability,1,2026/08/01 10:00:00,203.0.113.${i % 250},10.2.2.2,0.0.0.0,0.0.0.0,rule1,,,web-browsing,vsys1,Untrust,Trust,ae2,ae1,fwd,2026/08/01 10:00:00,1,1,443,52890,0,0,0x2000,tcp,reset-both,"mal,f${i}.php",Log4j RCE(91991),any,critical,client-to-server,${7233990000 + i},0x0,US,rng,0,,0,,,4,code-execution,AppThreat-8790,0x0`;
};

let seq = 0;
function body() {
  const b = [];
  for (let j = 0; j < batch; j++) {
    const i = seq++;
    if (mode === "envelope") b.push(JSON.stringify({ event: `auth failure for user${i % 1000} from 10.1.${(i >> 8) % 250}.${i % 250} seq=${i}`, time: 1755500000 + i, sourcetype: "app:auth" }));
    else if (mode === "bare-json") b.push(JSON.stringify({ receive_time: "2026/08/18 09:12:44", type: "CONFIG", admin: `admin${i % 100}`, src_ip: `10.0.9.${i % 250}`, result: "Succeeded", seq: i }));
    else b.push(panMixed(i));
  }
  return b.join("\n");
}
const path = mode === "pan-raw" ? "/services/collector/raw" : "/services/collector/event";

function post(payload) {
  return new Promise((resolve) => {
    const req = http.request({ host: HOST, port: PORT, path, method: "POST", agent,
      headers: { authorization: `Splunk ${TOK}`, "content-type": "text/plain", "content-length": Buffer.byteLength(payload) } }, (res) => {
      let d = ""; res.on("data", (c) => d += c);
      res.on("end", () => { try { resolve({ code: res.statusCode, j: JSON.parse(d) }); } catch { resolve({ code: res.statusCode, j: {} }); } });
    });
    req.on("error", () => resolve({ code: 0, j: {} }));
    req.end(payload);
  });
}

let reqs = 0, accepted = 0, dropped = 0, errs = 0, events = 0;
const single = mode === "pan-single";
const perReq = single ? 1 : batch;
const t0 = Date.now();
async function worker() {
  while (Date.now() - t0 < durMs) {
    const payload = single ? panMixed(seq++) : body();
    const r = await post(payload);
    reqs++; events += perReq;
    if (r.code !== 200) errs++;
    accepted += r.j.accepted ?? 0; dropped += r.j.dropped ?? 0;
  }
}
await Promise.all(Array.from({ length: conc }, worker));
const secs = (Date.now() - t0) / 1000;
console.log(JSON.stringify({ mode, conc, batch: perReq, secs: +secs.toFixed(1), reqs, reqPerSec: Math.round(reqs / secs), eventsPerSec: Math.round(events / secs), accepted, dropped, errs }));
