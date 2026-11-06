/** ExSIEM — release regression test. */
/**
 * A shipped record keeps its own fields on every receiver (Ingest D4,
 * docs/EXNORM.md).
 *
 * processIngestedLogs — the one path Beats, HEC, OTLP, the agent, the OCSF
 * importer, file_watch and the cloud pollers land their rows through — let the
 * gate's parse of the message win every typed column (`gate.parsedFields.x ??
 * log.x`) and spread the two documents with the parser's on top. So a Beats
 * document carrying ECS source.ip 10.1.1.1 whose message mentions 203.0.113.5
 * stored 203.0.113.5 in the one column `sourceIp = …` reads, exactly the defect
 * the generic route had (EXSIEM-104-001). Worse, three receivers put the
 * SENDER's own address into sourceIp as a fallback — the Beats shipper's TCP
 * peer, the HEC poster, the OTLP exporter — which the old precedence hid and
 * the new one would have promoted to a structured source on every event the
 * shipper forwarded.
 *
 * Now the receivers carry the sender's address as `posterIp`, and
 * processIngestedLogs builds its columns with receivedRowColumns on the merge
 * the generic and batch routes share: the record's own value wins, the parser
 * fills what the record left empty, the sender's address comes last, the two
 * documents merge leaf by leaf with the record's typed fields present in the
 * document too, and an agent-relayed syslog line keeps its canonical header
 * parse. The OCSF importer passes the whole row it computes instead of three
 * fields of it, and the Kafka punt consumer never hands the pipeline a missing
 * timestamp.
 *
 * DB-free: the real receivers' row builders, the real gate, and
 * processIngestedLogs with the writer's enqueue captured.
 *
 * Run: npx tsx tests/a-shipped-record-keeps-its-own-fields-on-every-receiver.test.ts
 */
process.env.DATABASE_URL ??= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ??= "x".repeat(64);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
import { readFileSync } from "node:fs";
import { join } from "node:path";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
}
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");
const stripComments = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:\\])\/\/.*$/gm, "$1");

async function main(): Promise<void> {
  const push = await import("../server/lib/pushIngestRow");
  const routes = await import("../server/routes");
  const { beatsDocToLog } = await import("../server/beatsReceiver");
  const hec = await import("../server/hecFormats");
  const { fromOcsf } = await import("../server/ocsf");
  const { batchLogWriter } = await import("../server/batchLogWriter");

  console.log("\n── 1. receivedRowColumns: the record, then the parser, then the sender ──");
  const gateOf = (parsedFields: Record<string, unknown>, normalizedPayload?: Record<string, unknown>) =>
    ({ level: "warn", category: "authentication", message: "parsed", parsedFields, normalizedPayload }) as any;
  const base = { timestamp: new Date(), source: "s", level: "info", category: "c", message: "m", rawPayload: {} };
  {
    const c = push.receivedRowColumns({ ...base, sourceIp: "10.1.1.1", posterIp: "10.9.9.9" }, gateOf({ sourceIp: "203.0.113.5", destinationIp: "10.2.2.2", user: "root" }));
    ok(c.sourceIp === "10.1.1.1", `the record's source address wins the column over the parser's  [got ${c.sourceIp}]`);
    ok(c.destinationIp === "10.2.2.2" && c.user === "root", "the parser fills what the record left empty");
  }
  ok(push.receivedRowColumns({ ...base, posterIp: "10.9.9.9" }, gateOf({ sourceIp: "203.0.113.5" })).sourceIp === "203.0.113.5",
    "the parser's address beats the sender's own");
  ok(push.receivedRowColumns({ ...base, posterIp: "10.9.9.9" }, gateOf({})).sourceIp === "10.9.9.9",
    "the sender's address is the last fallback, still applied when nothing else names a source");
  {
    const c = push.receivedRowColumns({ ...base, syslog: { category: "syslog", protocol: "udp" } as any }, gateOf({ protocol: "tcp" }));
    ok(c.category === "syslog" && c.protocol === "udp", `an agent-relayed syslog line keeps its canonical category and listener protocol  [${c.category} / ${c.protocol}]`);
    const d = push.receivedRowColumns({ ...base, protocol: "tcp", syslog: { category: "syslog", protocol: "udp" } as any }, gateOf({}));
    ok(d.protocol === "tcp", "…unless the record itself states a protocol");
  }
  {
    const c = push.receivedRowColumns({ ...base, sourceIp: "10.1.1.1", destinationIp: "10.2.2.2", port: 443, user: "alice", action: "allowed", protocol: "tcp" },
      gateOf({}, { source: { ip: "203.0.113.5" }, host: { name: "h" } }));
    const np: any = c.normalizedPayload;
    ok(np.source?.ip === "10.1.1.1" && np.destination?.ip === "10.2.2.2" && np.destination?.port === 443 && np.user?.name === "alice" && np.event?.action === "allowed" && np.network?.protocol === "tcp",
      `the record's typed fields are in the document too, so a document predicate finds what the column finds  [${JSON.stringify(np)}]`);
    ok(np.host?.name === "h", "…beside the parser's leaves");
  }
  ok(push.receivedRowColumns({ ...base, iocs: ["x1"] }, gateOf({ iocs: ["x2"] })).iocs?.join() === "x2,x1", "IOCs from both sides");
  ok(JSON.stringify(push.columnsDocument({})) === "{}", "a record with no typed fields contributes no document");

  console.log("\n── 2. the receivers carry the sender's address as posterIp, never as the source ──");
  {
    const r = beatsDocToLog({ message: "Failed password for root from 203.0.113.5 port 4444 ssh2", host: { name: "bastion" } }, "10.9.9.9") as any;
    ok(r.sourceIp === undefined && r.posterIp === "10.9.9.9", `Beats: a document without source.ip has no source address, and the shipper's peer is posterIp  [${r.sourceIp} / ${r.posterIp}]`);
    const s = beatsDocToLog({ message: "x", source: { ip: "10.1.1.1" } }, "10.9.9.9") as any;
    ok(s.sourceIp === "10.1.1.1" && s.posterIp === "10.9.9.9", "Beats: ECS source.ip is the source address; the peer stays a fallback");
  }
  {
    const e = hec.eventToLog({ event: "Failed password for root from 203.0.113.6 port 4444 ssh2", host: "web-1" }, "198.51.100.3") as any;
    ok(e && e.sourceIp === undefined && e.posterIp === "198.51.100.3", `HEC: a non-address host leaves no source address; the poster is posterIp  [${e?.sourceIp} / ${e?.posterIp}]`);
    const f = hec.eventToLog({ event: { msg: "x", src_ip: "10.0.9.14" } }, "198.51.100.3") as any;
    ok(f && f.sourceIp === "10.0.9.14" && f.posterIp === "198.51.100.3", "HEC: src_ip in the event is the source address");
    const g = hec.eventToLog("a plain text event ZZQX-1", "198.51.100.3") as any;
    ok(g && g.sourceIp === undefined && g.posterIp === "198.51.100.3", "HEC: a scalar event has no source address");
    const h = hec.rawLineToLog("a raw line ZZQX-2", {}, "198.51.100.3") as any;
    ok(h.sourceIp === undefined && h.posterIp === "198.51.100.3", "HEC: a raw line has no source address");
  }
  // routes.ts is read raw: a naive block-comment stripper is derailed by a `/*` inside a string or a regex literal.
  const rt = read("server/routes.ts");
  ok((rt.match(/const withIp = entries\.map\(\(e\) => \(\{ \.\.\.e, posterIp: req\.ip \}\)\);/g) || []).length === 3 && !/sourceIp: e\.sourceIp \?\? req\.ip/.test(rt),
    "OTLP logs, metrics and traces carry the exporter's address as posterIp");
  ok(/posterIp: remoteIp/.test(stripComments(read("server/otlpGrpc.ts"))) && !/sourceIp: e\.sourceIp \?\? remoteIp/.test(stripComments(read("server/otlpGrpc.ts"))),
    "…and so does OTLP over gRPC");
  ok(/posterIp = canonical\.sourceIp;/.test(rt) && /posterIp = m\[1\];/.test(rt) && /sourceIp: recordSourceIp, posterIp, destinationIp/.test(rt) && /const recordSourceIp: string \| undefined = normalizedSourceIp \?\? otlpRec\?\.sourceIp;/.test(rt),
    "the agent relay's sender address is posterIp on both relay branches");
  {
    const o = fromOcsf({ class_uid: 4001, time: 1760000000000, src_endpoint: { ip: "10.1.1.1", port: 51515 }, dst_endpoint: { ip: "10.2.2.2", port: 443 },
      connection_info: { protocol_name: "tcp" }, disposition: "Blocked", message: "ocsf net activity ZZQX-3" }) as any;
    ok(o.port === 443 && o.protocol === "tcp" && typeof o.action === "string" && o.normalizedPayload && typeof o.normalizedPayload === "object",
      `the OCSF reader computes port, protocol, action and a document  [${JSON.stringify({ p: o.port, t: o.protocol, a: o.action })}]`);
    ok(/port: n\.port, protocol: n\.protocol, action: n\.action, iocs: n\.iocs, normalizedPayload: n\.normalizedPayload,/.test(rt),
      "…and the import route passes them all, not three of them");
  }

  console.log("\n── 3. processIngestedLogs, end to end ──");
  const captured: any[] = [];
  (batchLogWriter as any).enqueue = (entry: any) => { captured.push(entry); return true; };
  const T = "d4-gate-tenant";
  const run = async (logs: any[]) => routes.processIngestedLogs(logs, T, "batch-" + captured.length, "beats");
  {
    const doc = { message: "Failed password for root from 203.0.113.5 port 4444 ssh2", source: { ip: "10.1.1.1" }, user: { name: "root" }, host: { name: "bastion-1" } };
    const r = await run([beatsDocToLog(doc, "10.9.9.9")]);
    const e = captured[captured.length - 1];
    ok(r.accepted === 1 && !!e, `the row reached the writer  [${JSON.stringify(r)}]`);
    ok(e?.sourceIp === "10.1.1.1", `Beats: the document's source.ip wins the column over the text's 203.0.113.5 and the peer's 10.9.9.9  [got ${e?.sourceIp}]`);
    ok(e?.user === "root", `the document's user.name lands  [got ${e?.user}]`);
    ok(e?.normalizedPayload?.source?.ip === "10.1.1.1", `the stored document's source.ip is the record's too  [got ${e?.normalizedPayload?.source?.ip}]`);
  }
  {
    await run([beatsDocToLog({ message: "Failed password for invalid user admin from 203.0.113.7 port 2222 ssh2" }, "10.9.9.9")]);
    const e = captured[captured.length - 1];
    ok(e?.sourceIp === "203.0.113.7", `Beats: without source.ip the parser's address lands, not the shipper's peer  [got ${e?.sourceIp}]`);
  }
  {
    // A line the gate stores (AppArmor parses it) that names no address at all.
    const before = captured.length;
    const r = await run([beatsDocToLog({ message: 'kernel: [12345.678] audit: type=1400 apparmor="DENIED" operation="open" profile="snap.d4gate" name="/etc/shadow" pid=4242 comm="d4gate"' }, "10.9.9.9")]);
    const e = captured[captured.length - 1];
    ok(r.accepted === 1 && captured.length === before + 1 && e?.sourceIp === "10.9.9.9", `Beats: with no address anywhere the peer is still the fallback  [${JSON.stringify(r)} / got ${e?.sourceIp}]`);
  }
  {
    const h = hec.eventToLog({ event: { msg: "Failed password for root from 203.0.113.8 port 4444 ssh2", src_ip: "10.0.9.14" }, sourcetype: "auth" }, "198.51.100.3");
    await run([h]);
    const e = captured[captured.length - 1];
    ok(e?.sourceIp === "10.0.9.14", `HEC: the event's src_ip wins the column over the text's address and the poster's  [got ${e?.sourceIp}]`);
  }
  {
    await run([{ ...base, source: "relay-host", message: "Failed password for root from 203.0.113.9 port 4444 ssh2", posterIp: "192.0.2.10",
      syslog: { category: "syslog", parserUsed: "syslog3164", protocol: "udp", facility: 4, severity: 6, appName: "sshd", hostname: "relay-host" } }]);
    const e = captured[captured.length - 1];
    ok(e?.category === "syslog" && e?.protocol === "udp" && e?.sourceIp === "203.0.113.9",
      `an agent-relayed syslog line keeps its canonical category and protocol, and the parsed address beats the relay sender  [${e?.category} / ${e?.protocol} / ${e?.sourceIp}]`);
  }

  console.log("\n── 4. the pipeline and the punt consumer ──");
  // processIngestedLogs lives in server/routes/ingestPipeline.ts since 2.1403.0 (module-size ratchet);
  // the no-parser-first-merge half still covers routes.ts as well.
  const pipe = read("server/routes/ingestPipeline.ts");
  ok(/const cols = receivedRowColumns\(log, gate\);/.test(pipe) && !/sourceIp: gate\.parsedFields\.sourceIp \?\? log\.sourceIp/.test(pipe + rt),
    "processIngestedLogs builds its columns with receivedRowColumns and keeps no parser-first merge of its own");
  const punt = stripComments(read("server/puntConsumer.ts"));
  ok(/timestamp: receivedAt\(value\.receivedAt\)/.test(punt) && /Number\.isNaN\(d\.getTime\(\)\)/.test(punt),
    "the Kafka punt consumer never hands the pipeline a missing or invalid timestamp (it threw on toISOString)");

  console.log(`\n  A shipped record keeps its own fields on every receiver: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
