/** ExSIEM — release regression test. */
/**
 * A stored document holds the address its column holds (EXSIEM-109-007, the
 * 2.1399.0 release assessment, High; docs/EXNORM.md).
 *
 * preferStructuredIp (EXSIEM-104-001) keeps a malformed structured address out
 * of the typed column and lets the parser's address fill it. The document was
 * still built from the record as received: columnsDocument copied the
 * receiver's address whatever it held, a pushed record's ExNorm document
 * carried it too, and both win the leaf-by-leaf merge over the parser's leaf.
 * So a Beats source.ip of "999.999.999.999", a HEC src_ip of the same, an OTLP
 * client.address/server.address that is not an address, or a pushed record's
 * garbage src_ip stored the parser's address in source_ip/destination_ip and
 * the sender's string in normalizedPayload.source.ip/destination.ip — a column
 * predicate and a document predicate disagreed about one event.
 *
 * DB-free, through the real code: the receivers' own row builders
 * (beatsDocToLog, hec.eventToLog, otlpLogsToEntries), the real gate, and
 * processIngestedLogs with the writer's enqueue captured; the batch route's
 * own handler; and the generic route's functions (pushedLogRow over
 * normalizeLog, gateLog, gatedPushedRow), which is what that handler runs.
 *
 * Run: npx tsx tests/a-stored-document-holds-the-address-its-column-holds.test.ts
 */
process.env.DATABASE_URL ??= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ??= "x".repeat(64);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
import { isIP } from "node:net";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
}

/**
 * An iptables line: the parser reads 203.0.113.9 → 198.51.100.4 from the text.
 * Each use gets its own packet id, because the gate drops a repeated line as a duplicate.
 */
let packet = 109000;
const LINE = () => `kernel: [123.4] IN=eth0 OUT= MAC=00 SRC=203.0.113.9 DST=198.51.100.4 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=${++packet} DF PROTO=TCP SPT=4444 DPT=22 WINDOW=1 RES=0x00 SYN URGP=0`;
const P_SRC = "203.0.113.9", P_DST = "198.51.100.4";
/** A line the gate stores that names no address at all. */
const NO_ADDR = 'kernel: [12345.678] audit: type=1400 apparmor="DENIED" operation="open" profile="snap.ip109" name="/etc/shadow" pid=4242 comm="ip109"';

async function main(): Promise<void> {
  const push = await import("../server/lib/pushIngestRow");
  const routes = await import("../server/routes");
  const { beatsDocToLog } = await import("../server/beatsReceiver");
  const hec = await import("../server/hecFormats");
  const otlp = await import("../server/otlpIngest");
  const { normalizeLog } = await import("../server/logNormalizer");
  const { gateLog } = await import("../server/logGate");
  const { batchLogWriter } = await import("../server/batchLogWriter");
  const socRouter = (await import("../server/routes/socOperations")).default;

  const captured: any[] = [];
  (batchLogWriter as any).enqueue = (entry: any) => { captured.push(entry); return true; };
  const doc = (e: any) => ({ s: e?.normalizedPayload?.source?.ip, d: e?.normalizedPayload?.destination?.ip });
  /** The row's columns and its document name the same two addresses. */
  const parity = (e: any, wantSrc: string | undefined, wantDst: string | undefined, label: string) => {
    const d = doc(e);
    ok(e?.sourceIp === wantSrc && e?.destinationIp === wantDst,
      `${label}: the columns hold ${wantSrc} / ${wantDst}  [${e?.sourceIp} / ${e?.destinationIp}]`);
    ok(d.s === e?.sourceIp && d.d === e?.destinationIp,
      `${label}: the stored document holds the same two addresses  [document ${d.s} / ${d.d}]`);
  };
  const ingest = async (log: any, via: string) => {
    const before = captured.length;
    const r = await routes.processIngestedLogs([log], "ip109-tenant", `b-${via}-${before}`, via);
    ok(r.accepted === 1 && captured.length === before + 1, `${via}: the row reached the writer  [${JSON.stringify(r)}]`);
    return captured[captured.length - 1];
  };

  console.log("\n── 1. a malformed structured address beside a valid parsed one, on every receiver ──");
  {
    const log = beatsDocToLog({ message: LINE(), source: { ip: "999.999.999.999" }, destination: { ip: "not-an-ip" } }, "10.9.9.9") as any;
    ok(log.sourceIp === "999.999.999.999" && log.destinationIp === "not-an-ip", "precondition — Beats hands both malformed addresses to the pipeline");
    parity(await ingest(log, "beats"), P_SRC, P_DST, "Beats");
  }
  {
    const log = hec.eventToLog({ event: LINE(), fields: { src_ip: "999.999.999.999" }, sourcetype: "linux:iptables" }, "198.51.100.3") as any;
    // Audit 110 ING-05/07: HEC now reads addresses by the standard grammar, so the
    // malformed value no longer reaches the pipeline from the converter at all.
    ok(log?.sourceIp === undefined, "HEC's converter refuses 999.999.999.999 (standard address grammar)");
    parity(await ingest(log, "hec"), P_SRC, P_DST, "HEC");
  }
  {
    const body = { resourceLogs: [{ resource: { attributes: [{ key: "service.name", value: { stringValue: "edge-fw" } }] },
      scopeLogs: [{ logRecords: [{ body: { stringValue: LINE() }, attributes: [
        { key: "client.address", value: { stringValue: "not-an-ip" } },
        { key: "server.address", value: { stringValue: "api.example.com" } }] }] }] }] };
    const [entry] = otlp.otlpLogsToEntries(body) as any[];
    ok(entry?.sourceIp === "not-an-ip" && entry?.destinationIp === "api.example.com",
      "precondition — OTLP hands client.address and server.address through as strings (a host name is legal semconv)");
    parity(await ingest({ ...entry, posterIp: "192.0.2.77" }, "otlp"), P_SRC, P_DST, "OTLP");
  }

  console.log("\n── 2. a malformed structured address and no parsed one ──");
  {
    // The column falls back to the sender (D6); the document must hold neither
    // the sender's address nor the malformed one.
    const e = await ingest(beatsDocToLog({ message: NO_ADDR, source: { ip: "999.999.999.999" }, destination: { ip: "db.internal" } }, "10.9.9.9"), "beats");
    ok(e?.sourceIp === "10.9.9.9" && e?.destinationIp === undefined, `Beats: the source column is the shipper's address, the last fallback  [${e?.sourceIp} / ${e?.destinationIp}]`);
    const d = doc(e);
    ok(d.s === undefined && d.d === undefined, `Beats: the document holds no malformed address and not the sender's  [document ${d.s} / ${d.d}]`);
    ok(e?.normalizedPayload?.destination === undefined || Object.keys(e.normalizedPayload.destination).length > 0,
      "…and an address-only family left empty is removed, not stored as {}");
  }

  console.log("\n── 3. the valid structured address still wins both, beside the parser's ──");
  {
    const e = await ingest(beatsDocToLog({ message: LINE(), source: { ip: "10.1.1.1" }, destination: { ip: "2001:db8::7" } }, "10.9.9.9"), "beats");
    parity(e, "10.1.1.1", "2001:db8::7", "Beats, valid structured IPv4 and IPv6");
    ok(e?.normalizedPayload?.source?.port === 4444 && e?.normalizedPayload?.destination?.port === 22,
      `…and the parser's other leaves in those families are kept  [${JSON.stringify(e?.normalizedPayload?.source)} / ${JSON.stringify(e?.normalizedPayload?.destination)}]`);
  }

  console.log("\n── 4. the batch route's own handler, and the generic route's merge ──");
  {
    const layer = (socRouter as any).stack.find((l: any) => l.route?.path === "/logs/ingest/batch" && l.route?.methods?.post);
    ok(!!layer, "POST /logs/ingest/batch is on the SOC router");
    const handler = layer.route.stack[layer.route.stack.length - 1].handle;
    const before = captured.length;
    const req: any = { body: { logs: [{ message: LINE(), source: { ip: "not-an-ip" }, destination: { ip: "999.1.1.1" } }] }, tenantId: "ip109-tenant", ip: "127.0.0.1", headers: {} };
    let json: any;
    const res: any = { status() { return this; }, json(b: unknown) { json = b; return this; } };
    await handler(req, res);
    ok(json?.accepted === 1 && captured.length === before + 1, `batch: the row reached the writer  [${JSON.stringify(json)}]`);
    parity(captured[captured.length - 1], P_SRC, P_DST, "batch route");
  }
  {
    // POST /api/logs/ingest: pushedLogRow over normalizeLog, the gate on the message, gatedPushedRow.
    const obj = { message: LINE(), source_ip: "not-an-ip", dest_ip: "999.1.1.1" };
    const norm = normalizeLog(obj);
    // Audit 110 ING-08: the normalizer refuses a malformed address itself now.
    ok((norm.normalizedPayload as any)?.source?.ip === undefined && norm.sourceIp === undefined,
      "the normalizer refuses the malformed source_ip in both its column and its document");
    const row = push.pushedLogRow(obj, norm, { now: new Date(), sourceName: "api" });
    const gate = await gateLog(row.message, row.source, row.level, row.category, "ip109-tenant");
    parity(push.gatedPushedRow(row, gate as any), P_SRC, P_DST, "generic route");
  }

  console.log("\n── 5. the invariant, over every combination ──");
  // For every structured value × parser value × whether the record also put it
  // in its own document: the document's leaf is the column's address (before
  // the sender's fallback), and is never a non-address.
  {
    const STRUCTURED = [undefined, "10.1.1.1", "2001:db8::1", "not-an-ip", "999.999.999.999", "api.example.com", "1.2.3", " 10.1.1.1"];
    const PARSED = [undefined, "203.0.113.9"];
    let cases = 0, bad = 0;
    const examples: string[] = [];
    for (const s of STRUCTURED) for (const p of PARSED) for (const inDoc of [false, true]) for (const via of ["gated", "received"] as const) {
      cases++;
      const gate: any = { level: "info", category: "network", message: "m", parsedFields: { sourceIp: p, destinationIp: p },
        normalizedPayload: p ? { source: { ip: p, port: 1 }, destination: { ip: p } } : {} };
      const rec: any = { sourceIp: s, destinationIp: s, posterIp: "192.0.2.200",
        normalizedPayload: inDoc && s !== undefined ? { source: { ip: s }, destination: { ip: s } } : undefined };
      const r: any = via === "gated" ? push.gatedPushedRow(rec, gate) : push.receivedRowColumns(rec, gate);
      const selected = push.preferStructuredIp(s, p);
      const np = r.normalizedPayload ?? {};
      for (const [side, leaf] of [["source", np.source?.ip], ["destination", np.destination?.ip]] as const) {
        const good = selected !== undefined ? leaf === selected : (leaf === undefined || (typeof leaf === "string" && isIP(leaf) !== 0));
        const notSender = leaf !== "192.0.2.200";
        if ((!good || !notSender) && ++bad <= 6) examples.push(`${via} s=${JSON.stringify(s)} p=${p} inDoc=${inDoc}: ${side} column ${selected} document ${JSON.stringify(leaf)}`);
      }
    }
    ok(cases === 64, `5: ${cases} combinations exercised`);
    ok(bad === 0, `5: in every one the document's address leaves are the selected addresses and never a non-address or the sender's (${bad} wrong)\n      ${examples.join("\n      ")}`);
  }

  console.log(`\n  A stored document holds the address its column holds: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
