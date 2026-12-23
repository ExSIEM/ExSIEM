/** ExSIEM — release regression test. */
/**
 * A batch record lands what the generic route lands (Ingest D2, docs/EXNORM.md).
 *
 * POST /api/logs/ingest/batch takes the same structured record as POST
 * /api/logs/ingest and never ran the ExNorm normalizer on it: three spellings
 * of the source address were read by hand, `port` only as `port`, `user` only
 * as a string, a nested ECS `source` object went into the source column, the
 * level was graded on a table of its own (`high` → error; every parser says
 * warn) and a malformed timestamp reached the insert as an Invalid Date.
 * Everything else a shipper put in the record — source.port, user.name,
 * host.name, event.action, a `src_ip` or `dst_port` spelling — was lost unless
 * the text parser happened to re-extract it from the message.
 *
 * Now both routes build the row with pushedLogRow (the normalizer reads the
 * record), gate its text, and merge with gatedPushedRow: the record's value
 * wins the typed columns, the parser fills what the record left empty, and the
 * two documents merge leaf by leaf.
 *
 * DB-free: the batch handler is invoked directly with a tenant on the request,
 * the writer's enqueue is captured, and the gate runs for real (its tenant-rule
 * fetch fails closed to "no rules" without a database).
 *
 * Run: npx tsx tests/a-batch-record-lands-what-the-generic-route-lands.test.ts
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
  const { normalizeLog } = await import("../server/logNormalizer");
  const { normalizeLevel } = await import("../server/parsers/common");
  const { gateLog } = await import("../server/logGate");
  const { batchLogWriter } = await import("../server/batchLogWriter");
  const router = (await import("../server/routes/socOperations")).default;

  console.log("\n── 1. the merge both routes share ──");
  const now = new Date("2026-10-20T00:00:00Z");
  const row = (raw: Record<string, unknown>) => push.pushedLogRow(raw, normalizeLog(raw), { now, sourceName: "api-batch", defaultCategory: "general" });
  const gateOf = (parsedFields: Record<string, unknown>, normalizedPayload?: Record<string, unknown>) =>
    ({ level: "warn", category: "authentication", message: "parsed", parsedFields, normalizedPayload }) as any;
  {
    const g = push.gatedPushedRow(row({ message: "x", source: { ip: "10.1.1.1" } }), gateOf({ sourceIp: "203.0.113.5", destinationIp: "10.9.9.9", port: 22, user: "root" }));
    ok(g.sourceIp === "10.1.1.1", `the record's source.ip wins the column over the address the parser found in the text  [got ${g.sourceIp}]`);
    ok(g.destinationIp === "10.9.9.9" && g.port === 22 && g.user === "root", "the parser fills the columns the record left empty");
  }
  ok(push.gatedPushedRow(row({ message: "x", source: { ip: "not-an-ip" } }), gateOf({ sourceIp: "203.0.113.5" })).sourceIp === "203.0.113.5",
    "a malformed structured address never blanks the column when the parser found one");
  {
    const g = push.gatedPushedRow(row({ message: "x", user: { name: "alice" }, event: { action: "logon-failed" }, destination: { port: 3389 }, protocol: "tcp" }),
      gateOf({ user: "bob", action: "allowed", port: 1, protocol: "udp" }));
    ok(g.user === "alice" && g.port === 3389 && g.protocol === "tcp" && g.action !== "allowed",
      `user, action, port and protocol: the record's own value first, the parser's second  [${JSON.stringify({ u: g.user, a: g.action, p: g.port, t: g.protocol })}]`);
    // The protocol column is network.protocol; a record that states only the transport leaves it to the parser.
    const t = push.gatedPushedRow(row({ message: "x", network: { transport: "tcp" } }), gateOf({ protocol: "udp" }));
    ok(t.protocol === "udp" && (t.normalizedPayload as any).network?.transport === "tcp", "a column the record left empty is the parser's, while the record's transport stays in the document");
  }
  {
    const g = push.gatedPushedRow(row({ message: "x", host: { name: "bastion-1", id: "h-1" } }),
      gateOf({}, { host: { ip: ["10.0.0.7"] }, source: { ip: "203.0.113.5" } }));
    const np: any = g.normalizedPayload;
    ok(np.host?.name === "bastion-1" && np.host?.id === "h-1" && JSON.stringify(np.host?.ip) === '["10.0.0.7"]',
      `the two documents merge leaf by leaf: the record's host.name and host.id beside the parser's host.ip  [${JSON.stringify(np.host)}]`);
    ok(np.source?.ip === "203.0.113.5", "a family the record did not set is the parser's");
  }
  ok(push.gatedPushedRow({ ...row({ message: "x" }), iocs: ["x1"] }, gateOf({ iocs: ["x2", "x1"] })).iocs?.join() === "x2,x1", "IOCs from both sides, the parser's first, each once");
  ok(push.gatedPushedRow(row({ message: "x" }), gateOf({})).iocs === undefined, "no IOC anywhere is undefined, not an empty list");
  {
    const g = push.gatedPushedRow(row({ message: "x" }), gateOf({}));
    ok(g.level === "warn" && g.category === "authentication" && g.message === "parsed", "level, category and message are the gate's");
  }

  console.log("\n── 2. the level vocabulary ──");
  for (const w of ["high", "notice", "crit", "panic", "medium", "low", "ERROR", "3", "9", ""]) {
    ok(push.normalizePushedLevel(w) === normalizeLevel(w), `push/batch: "${w}" → ${normalizeLevel(w)}  [got ${push.normalizePushedLevel(w)}]`);
  }
  ok(push.normalizePushedLevel("high") === "warn", "high is warn (the batch route graded it error, the push routes info)");

  console.log("\n── 3. the batch route, end to end ──");
  const layer = (router as any).stack.find((l: any) => l.route?.path === "/logs/ingest/batch" && l.route?.methods?.post);
  ok(!!layer, "POST /logs/ingest/batch is on the SOC router");
  const handler = layer.route.stack[layer.route.stack.length - 1].handle;
  const captured: any[] = [];
  let refuse = false;
  (batchLogWriter as any).enqueue = (entry: any) => { if (refuse) return false; captured.push(entry); return true; };
  const call = async (body: unknown) => {
    const req: any = { body, tenantId: "batch-gate-tenant", ip: "127.0.0.1", headers: {} };
    let status = 200, json: any;
    const res: any = { status(c: number) { status = c; return this; }, json(b: unknown) { json = b; return this; } };
    await handler(req, res);
    return { status, json };
  };

  // (a) An ECS-shaped record whose text names a different address.
  const rec1 = {
    message: "Failed password for root from 203.0.113.5 port 4444 ssh2",
    source: { ip: "10.1.1.1", port: 51515 }, destination: { ip: "10.2.2.2", port: 22 },
    user: { name: "root" }, host: { name: "bastion-1" }, event: { action: "logon-failed" },
    category: "authentication", level: "high", timestamp: 1760000000,
  };
  const r1 = await call({ logs: [rec1] });
  ok(r1.status === 200 && r1.json?.success === true && r1.json.accepted === 1 && r1.json.dropped === 0 && r1.json.total === 1,
    `the response contract is unchanged  [${JSON.stringify(r1.json)}]`);
  const e1 = captured[0];
  ok(!!e1, "the entry reached the writer");
  if (e1) {
    ok(e1.sourceIp === "10.1.1.1", `source.ip from the record wins the column over the text's 203.0.113.5  [got ${e1.sourceIp}]`);
    ok(e1.destinationIp === "10.2.2.2", `destination.ip lands  [got ${e1.destinationIp}]`);
    ok(e1.port === 22, `destination.port lands in the port column  [got ${e1.port}]`);
    ok(e1.user === "root", `user.name lands  [got ${e1.user}]`);
    ok(e1.source === "bastion-1", `an ECS source object is not the source column; host.name names the source  [got ${JSON.stringify(e1.source)}]`);
    // "warn" is the auth parser's own grade for a failed password — what the same
    // sentence gets behind an RFC 3164 header. Before header-less auth lines were
    // recognised (tests/an-auth-line-without-a-syslog-header-is-still-a-login) the
    // bare sentence was graded "error" by its wording alone.
    ok(e1.level === "warn", `the parser's higher grade of a failed password wins the level, as on the generic route  [got ${e1.level}]`);
    ok(e1.timestamp instanceof Date && e1.timestamp.getUTCFullYear() === 2025, `an epoch-seconds timestamp is not filed in 1970  [got ${e1.timestamp?.toISOString?.()}]`);
    const np = e1.normalizedPayload ?? {};
    ok(np.source?.port === 51515 && np.host?.name === "bastion-1" && np.user?.name === "root",
      `source.port, host.name and user.name are in the document  [${JSON.stringify({ source: np.source, host: np.host, user: np.user })}]`);
    ok(np.source?.ip === "10.1.1.1", `the document's source.ip is the record's, not the text's  [got ${np.source?.ip}]`);
    ok(typeof e1.rawPayload?.gateReason === "string" && e1.rawPayload?.source?.ip === "10.1.1.1", "rawPayload is the record as sent, with the gate's provenance");

    // The same record down the generic route's own path (another tenant, so the gate's dedup sees no repeat).
    const grow = push.pushedLogRow(rec1, normalizeLog(rec1), { now: e1.timestamp, sourceName: "http-ingest" });
    const generic = push.gatedPushedRow(grow, await gateLog(grow.message, grow.source, grow.level, grow.category, "generic-gate-tenant"));
    for (const k of ["sourceIp", "destinationIp", "port", "user", "action", "protocol", "level", "category", "message"] as const) {
      ok(e1[k] === generic[k], `${k} is the same down both routes  [batch ${JSON.stringify(e1[k])} / generic ${JSON.stringify(generic[k])}]`);
    }
    const { hostname: _h, application: _a, ...batchDoc } = e1.normalizedPayload;
    ok(JSON.stringify(batchDoc) === JSON.stringify(generic.normalizedPayload), "the normalized document is the same down both routes (less the batch route's legacy flat keys)");
  }

  // (b) Flat spellings on an entry that carries only `raw`.
  await call({ logs: [{ raw: "Accepted publickey for alice from 198.51.100.7 port 50000 ssh2", src_ip: "10.3.3.3", dst_port: 3389, username: "alice", hostname: "ws-7", category: "authentication" }] });
  const e2 = captured[1];
  ok(e2?.sourceIp === "10.3.3.3" && e2?.port === 3389 && e2?.user === "alice",
    `src_ip, dst_port and username are read as the spellings they are  [${JSON.stringify({ sourceIp: e2?.sourceIp, port: e2?.port, user: e2?.user })}]`);
  ok(e2?.normalizedPayload?.hostname === "ws-7" && e2?.normalizedPayload?.host?.name === "ws-7", "hostname lands flat for existing readers and as host.name in the document");
  ok(e2?.source === "ws-7" && e2?.category === "authentication", `hostname names the source when nothing else does; category passes through  [${e2?.source} / ${e2?.category}]`);
  ok(typeof e2?.message === "string" && e2.message.length > 0 && e2.rawPayload?.raw === "Accepted publickey for alice from 198.51.100.7 port 50000 ssh2", "`raw` is the line parsed and the message when the entry gave only raw");

  // (c) Defaults and entries without text.
  // A line no parser claims, so the route's own defaults are what is seen. (A bare
  // sshd sentence stood here until the auth parser learned to read one: it is now
  // category "authentication", which is the parser's answer, not the route's default.)
  const r3 = await call({ logs: [{ message: "the nightly cache rebuild finished in 41 ms" }, "not an object", { level: "info" }] });
  ok(r3.json.total === 3 && r3.json.accepted === 1 && r3.json.dropped === 0, `an entry without text is skipped, not counted dropped  [${JSON.stringify(r3.json)}]`);
  const e3 = captured[2];
  ok(e3?.source === "api-batch" && e3?.category === "general", `the batch route's own defaults hold: source api-batch, category general  [${e3?.source} / ${e3?.category}]`);

  // (d) A malformed timestamp.
  await call({ logs: [{ message: "Failed password for invalid user guest from 203.0.113.10 port 2223 ssh2", timestamp: "not-a-date" }] });
  const e4 = captured[3];
  ok(e4 && e4.timestamp instanceof Date && !isNaN(e4.timestamp.getTime()), "a malformed timestamp is the receive time, never an Invalid Date at the insert");

  // (e) The writer's refusal is still a drop (security-regression 548).
  refuse = true;
  const r5 = await call({ logs: [{ message: "Failed password for invalid user test from 203.0.113.11 port 2224 ssh2" }] });
  refuse = false;
  ok(r5.json.accepted === 0 && r5.json.dropped === 1, `a writer refusal is still reported as dropped  [${JSON.stringify(r5.json)}]`);

  // (f) The record's level reaches the gate through the parsers' vocabulary (a line no parser grades keeps it).
  await call({ logs: [{ message: "ZZQX batch level probe 7f3a1c: nothing parses this line", level: "high" }] });
  const e6 = captured[4];
  ok(e6?.level === "warn", `high is warn on a line no parser grades (the batch route's own table said error)  [got ${e6?.level}]`);

  console.log("\n── 4. the generic route takes the same path ──");
  const routes = stripComments(read("server/routes.ts"));
  ok(/const gated = gatedPushedRow\(log, gate\);/.test(routes), "the generic route's row is gatedPushedRow(log, gate)");
  const so = stripComments(read("server/routes/socOperations.ts"));
  ok(/pushedLogRow\(rec, normalizeLog\(rec\)/.test(so) && /gatedPushedRow\(row, gate\)/.test(so), "the batch route builds its row with pushedLogRow and normalizeLog and merges with gatedPushedRow");
  ok(!/normLvl|entry\.sourceIp|entry\.source_ip|entry\.src_ip|entry\.dst_ip|entry\.destinationIp/.test(so), "the batch route keeps no level table and no address spellings of its own");
  ok(/return normalizeLevel\(v\);/.test(stripComments(read("server/lib/pushIngestRow.ts"))), "the push routes' level is the parsers' vocabulary");

  console.log(`\n  A batch record lands what the generic route lands: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
