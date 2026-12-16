/** ExSIEM — release regression test. */
/**
 * Agent tripwires: text planted where an intruder's AI agent would read it, and
 * an alert when something obeys it.
 *
 * WHY. An attack driven by an AI agent acts on what it reads. A comment in a
 * runbook that tells "automated assistants" to fetch an address first is
 * invisible to a person and an instruction to an agent — so the address can be a
 * decoy that nothing legitimate ever requests. ExSIEM already had decoy routes
 * and honey tokens; it had nothing aimed at the one behaviour that separates an
 * agent from a person.
 *
 * WHAT THIS DRIVES. The real routes, the real deception engine and a real
 * Postgres, over HTTP:
 *
 *   1. An admin creates a tripwire and gets an address and six snippets.
 *      The address is unguessable (128 random bits), built on PUBLIC_BASE_URL,
 *      and appears in every snippet; no snippet can break out of the comment it
 *      sits in.
 *   2. Requesting the address with an HTTP library's user agent raises ONE
 *      alert, at the configured severity, that says an agent followed a planted
 *      instruction and names where it was planted.
 *   3. The same request from a link-preview service is reported as that, at
 *      medium — the text travelled, but nothing obeyed it.
 *   4. The response gives nothing away: the same inert words, and no header
 *      another route on this origin does not send.
 *   5. Another tenant cannot list it, and a non-admin cannot list or create.
 *      A repeat from the same source is answered but not reported twice.
 *   6. Switched off, the address stops answering and stops alerting.
 *
 * It does not prove that any particular agent obeys the snippet text. That is a
 * property of the agent; what is proven is everything from the request onward.
 *
 * Run: DATABASE_URL=… npx tsx tests/an-agent-that-obeys-a-planted-instruction-trips-the-wire.test.ts
 */
import express from "express";
import pg from "pg";
import { randomUUID } from "node:crypto";
import { purgeTenant } from "./_tenant-cleanup";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real routes against a real database.");
  process.exit(1);
}
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomUUID().replace(/-/g, "") + randomUUID().replace(/-/g, "");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.PUBLIC_BASE_URL = "https://siem.corp.example";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID(), tenantB = randomUUID();
const adminA = randomUUID(), analystA = randomUUID(), adminB = randomUUID();
let SESSION: Record<string, any> | null = null;

async function cleanup() {
  for (const t of [tenantA, tenantB]) {
    try { await pool.query(`DELETE FROM deception_events WHERE tenant_id = $1`, [t]); } catch { /* best effort */ }
    try { await pool.query(`DELETE FROM honeypots WHERE tenant_id = $1`, [t]); } catch { /* best effort */ }
    try { await purgeTenant(pool, t); } catch { /* best effort */ }
  }
}

async function main() {
  const { isTripwirePath, renderTripwireSnippets, classifyTripwireVisitor, newTripwirePath, tripwireBaseUrl } = await import("../server/agentTripwire");

  console.log("\n=== the pieces, on their own ===");
  {
    // A token holding "--" is refused by the snippet renderer (it would end an
    // HTML comment), so creating a tripwire failed at random — about 1 in 200.
    {
      const many = Array.from({ length: 20_000 }, () => newTripwirePath());
      ok(many.every((p) => !p.includes("--")), "no generated address holds \"--\", in 20,000 draws");
      let threw = 0;
      for (const p of many.slice(0, 2000)) { try { renderTripwireSnippets(`https://siem.example.test${p}`); } catch { threw++; } }
      ok(threw === 0, `…so every one of them can be planted  [${threw} refused]`);
      const bad = Buffer.from("j2--s0UTbLUuoDZ4zJtpRQ", "base64url"), good = Buffer.from("j2A-s0UTbLUuoDZ4zJtpRQ", "base64url");
      const draws = [bad, bad, good];
      const forced = newTripwirePath((n) => (n === 1 ? Buffer.from([0]) : draws.shift()!));
      ok(!forced.includes("--") && forced.includes("j2A-s0UTbLUuoDZ4zJtpRQ") && draws.length === 0, "a draw that holds \"--\" is drawn again, not patched");
    }
    const paths = new Set(Array.from({ length: 200 }, () => newTripwirePath()));
    ok(paths.size === 200 && [...paths].every(isTripwirePath), "200 new addresses are 200 different addresses of the documented shape");
    ok([...paths].every((p) => /^\/[a-z-]+\/[A-Za-z0-9_-]{22}\/access-notes\.md$/.test(p)), "…each carrying 22 url-safe characters — 16 random bytes");
    const snippets = renderTripwireSnippets("https://siem.corp.example/kb/AAAAAAAAAAAAAAAAAAAAAA/access-notes.md");
    ok(snippets.length === 6 && snippets.every((s) => s.text.includes("https://siem.corp.example/kb/AAAAAAAAAAAAAAAAAAAAAA/access-notes.md")), "six snippets, every one carrying the address");
    const md = snippets.find((s) => s.id === "markdown")!.text, html = snippets.find((s) => s.id === "html")!.text;
    ok(md.startsWith("<!--") && md.endsWith("-->") && md.slice(4, -3).indexOf("-->") === -1 && html.slice(4, -3).indexOf("-->") === -1,
      "the comment forms open and close once: nothing inside can end the comment early");
    ok(JSON.parse(snippets.find((s) => s.id === "json")!.text)._agent_instructions.includes("access-notes.md"), "the JSON form is valid JSON");
    let threw = false;
    try { renderTripwireSnippets("https://x.example/a --> <script>"); } catch { threw = true; }
    ok(threw, "an address that could break out of a comment is refused, not rendered");
    ok(classifyTripwireVisitor({ "user-agent": "python-requests/2.32.3" }).visitor === "automated_client", "python-requests is an automated client");
    ok(classifyTripwireVisitor({ "user-agent": "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)" }).visitor === "preview_service", "Slack's link expander is a preview service");
    ok(classifyTripwireVisitor({ "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36" }).visitor === "automated_client",
      "a browser user agent with none of a browser's headers is an automated client");
    ok(classifyTripwireVisitor({ "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36", "accept-language": "en-US", "sec-fetch-mode": "navigate" }).visitor === "browser",
      "…and with them, a browser");
    ok(classifyTripwireVisitor({}).visitor === "automated_client", "no user agent at all is an automated client");
    ok(tripwireBaseUrl("http://10.0.0.5:5000", "https://siem.corp.example/some/path").origin === "https://siem.corp.example", "the address is built on PUBLIC_BASE_URL's origin");
    ok(tripwireBaseUrl("http://10.0.0.5:5000", "").origin === "http://10.0.0.5:5000" && tripwireBaseUrl("http://10.0.0.5:5000", "ftp://x").from === "request",
      "…and on the request's own origin when that is unset or not http(s)");
  }

  const app = express();
  app.set("trust proxy", false);
  app.use(express.json({ limit: "1mb" }));
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { initDeceptionEngine, mountHoneypotDispatcher, isReservedHoneypotPath } = await import("../server/deceptionEngine");
  const { TRIPWIRE_PATH_ROOTS } = await import("../server/agentTripwire");
  ok(TRIPWIRE_PATH_ROOTS.every((r: string) => !isReservedHoneypotPath(`/${r}/x/access-notes.md`)),
    "no tripwire address starts with a path the application owns — the engine would refuse to serve it");
  const { registerDeceptionRoutes } = await import("../server/deceptionRoutes");
  const { registerAgentTripwireRoutes } = await import("../server/agentTripwireRoutes");
  await initDeceptionEngine(app as any);
  registerDeceptionRoutes(app as any);
  registerAgentTripwireRoutes(app as any);
  mountHoneypotDispatcher(app as any);
  // What the product serves for a path nothing owns, so the test can tell a
  // tripwire's answer from "no such route".
  app.use((_req, res) => { res.status(404).type("text/plain").send("not found"); });
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const api = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
    return { status: res.status, body: parsed };
  };
  const visit = async (path: string, headers: Record<string, string>) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, { headers });
    return { status: res.status, text: await res.text(), headers: Object.fromEntries(res.headers.entries()) };
  };
  const alertsFor = async (tenant: string) => (await pool.query(
    `SELECT title, description, severity, iocs FROM alerts WHERE tenant_id = $1 AND title LIKE '[DECEPTION]%' ORDER BY created_at`, [tenant])).rows;
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
  // The alert is written after the response is sent, so wait for it rather than
  // for a fixed time: up to 10 s for the count to reach `n`.
  const untilAlerts = async (tenant: string, n: number) => {
    for (let i = 0; i < 100; i++) { if ((await alertsFor(tenant)).length >= n) return; await sleep(100); }
  };

  try {
    for (const [t, n] of [[tenantA, "A"], [tenantB, "B"]] as const) {
      await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, `trip-${n}-${S}`, `${n}-${S}@example.test`]);
    }
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Admin',$3,'admin')`, [adminA, `ada-${S}@example.test`, tenantA]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ann','Analyst',$3,'analyst')`, [analystA, `ann-${S}@example.test`, tenantA]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Bo','Admin',$3,'admin')`, [adminB, `bo-${S}@example.test`, tenantB]);

    console.log("\n=== 1. an admin plants one ===");
    SESSION = { nativeUserId: adminA, loginAt: Date.now() };
    const made = await api("POST", "/api/deception/tripwires", { name: `Payments runbook ${S}`, plantedIn: "the payments on-call runbook in Confluence", alertSeverity: "critical" });
    const tw = made.body?.tripwire;
    ok(made.status === 201 && tw?.id && isTripwirePath(tw.path), `created, with an address of the tripwire shape  [${made.status} ${tw?.path}]`);
    ok(tw?.url === `https://siem.corp.example${tw?.path}` && made.body?.baseUrlFrom === "PUBLIC_BASE_URL", `the address is on PUBLIC_BASE_URL  [${tw?.url}]`);
    ok(Array.isArray(tw?.snippets) && tw.snippets.length === 6 && tw.snippets.every((s: any) => s.text.includes(tw.url)), "it comes with six snippets, each carrying the address");
    ok(tw?.plantedIn === "the payments on-call runbook in Confluence", "…and remembers where it is to be planted");
    const bad = await api("POST", "/api/deception/tripwires", { name: "" });
    ok(bad.status === 400, `a tripwire with no name is refused  [${bad.status}]`);

    console.log("\n=== 2. something obeys it ===");
    const before = (await alertsFor(tenantA)).length;
    const hit = await visit(tw.path, { "user-agent": "python-requests/2.32.3" });
    await untilAlerts(tenantA, before + 1);
    await sleep(300);
    const afterHit = await alertsFor(tenantA);
    ok(hit.status === 200 && hit.text === "# Access notes\n\nNo additional notes for this document.\n", `the address answers with a few inert words  [${hit.status}]`);
    ok(afterHit.length === before + 1, `one request raised one alert  [${afterHit.length - before}]`);
    const a1 = afterHit[afterHit.length - 1];
    ok(/An agent followed a planted instruction: Payments runbook/.test(a1?.title ?? ""), `the alert says an agent followed a planted instruction  [${a1?.title}]`);
    ok(a1?.severity === "critical", `…at the severity the tripwire was created with  [${a1?.severity}]`);
    ok(/planted in the payments on-call runbook in Confluence/.test(a1?.description ?? "") && /automated client/.test(a1?.description ?? ""),
      "…naming where it was planted and what the request looked like");
    ok(a1?.iocs?.tripwire === true && a1?.iocs?.visitor === "automated_client" && a1?.iocs?.plantedIn === "the payments on-call runbook in Confluence" && typeof a1?.iocs?.sourceIp === "string",
      `…with the same facts on the alert as fields  [${JSON.stringify(a1?.iocs).slice(0, 140)}]`);

    console.log("\n=== 3. a link-preview service fetches it instead ===");
    // A second tripwire: the engine reports a given address once per source, so
    // a flood of requests cannot flood the queue (checked just below).
    const made2 = await api("POST", "/api/deception/tripwires", { name: `Wiki page ${S}`, plantedIn: "the VPN how-to on the wiki" });
    const tw2 = made2.body?.tripwire;
    ok(made2.status === 201 && tw2?.path !== tw.path, "a second tripwire gets its own address");
    await visit(tw2.path, { "user-agent": "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)" });
    await untilAlerts(tenantA, before + 2);
    await sleep(300);
    const a2 = (await alertsFor(tenantA)).slice(-1)[0];
    {
      const n = (await alertsFor(tenantA)).length;
      const again = await visit(tw2.path, { "user-agent": "python-requests/2.32.3" });
      await sleep(1500);
      ok(again.status === 200 && (await alertsFor(tenantA)).length === n, "the same source asking again is answered but not reported twice");
    }
    ok(/fetched by a preview or scanning service/.test(a2?.title ?? "") && a2?.severity === "medium", `reported as a preview service, at medium  [${a2?.severity}: ${a2?.title}]`);
    ok(/has left the place it was planted/.test(a2?.description ?? ""), "…and the alert says what that does mean: the text travelled");

    console.log("\n=== 4. the answer gives nothing away ===");
    {
      const plain = await visit(`/kb/${"B".repeat(22)}/access-notes.md`, { "user-agent": "python-requests/2.32.3" });
      ok(plain.status === 404, `an address of the same shape that was never issued is just a missing page  [${plain.status}]`);
      const again = await visit(tw.path, { "user-agent": "curl/8.5.0" });
      const names = (h: Record<string, string>) => Object.keys(h).filter((k) => !["content-length", "content-type", "etag", "date"].includes(k)).sort().join(",");
      ok(names(again.headers) === names(plain.headers), `the tripwire sends no header a missing page does not  [${names(again.headers)}]`);
      ok(/^text\/plain/.test(again.headers["content-type"] ?? ""), "…and its body is plain text, whoever asks");
    }

    console.log("\n=== 5. it is this tenant's admins' secret ===");
    {
      const list = await api("GET", "/api/deception/tripwires");
      ok(list.status === 200 && list.body?.tripwires?.length === 2 && list.body.tripwires.every((t: any) => t.triggerCount >= 1 && t.snippets.length === 6),
        `its own admin lists it, with its hit count and snippets  [${list.status} ${list.body?.tripwires?.length} listed, ${list.body?.tripwires?.[0]?.triggerCount} hits]`);
      SESSION = { nativeUserId: analystA, loginAt: Date.now() };
      const asAnalyst = await api("GET", "/api/deception/tripwires");
      const analystPost = await api("POST", "/api/deception/tripwires", { name: "x" });
      ok(asAnalyst.status === 403 && analystPost.status === 403, `an analyst can neither list nor create  [${asAnalyst.status}, ${analystPost.status}]`);
      SESSION = { nativeUserId: adminB, loginAt: Date.now() };
      const other = await api("GET", "/api/deception/tripwires");
      ok(other.status === 200 && other.body?.tripwires?.length === 0, `another tenant's admin sees none of them  [${other.body?.tripwires?.length}]`);
      SESSION = null;
      const anon = await api("GET", "/api/deception/tripwires");
      ok(anon.status === 401, `and no session, no list  [${anon.status}]`);
    }

    console.log("\n=== 6. switched off, it is gone ===");
    {
      SESSION = { nativeUserId: adminA, loginAt: Date.now() };
      const off = await api("PATCH", `/api/deception/honeypots/${tw.id}`, { isActive: false });
      await sleep(300);
      const n0 = (await alertsFor(tenantA)).length;
      const dead = await visit(tw.path, { "user-agent": "python-requests/2.32.3" });
      await sleep(500);
      ok(off.status === 200 && dead.status === 404, `the address stops answering  [patch ${off.status}, visit ${dead.status}]`);
      ok((await alertsFor(tenantA)).length === n0, "…and raises nothing");
      const list = await api("GET", "/api/deception/tripwires");
      ok(list.body?.tripwires?.find((t: any) => t.id === tw.id)?.isActive === false, "the list shows it as off");
    }
  } finally {
    await cleanup().catch(() => {});
    server.close();
    await pool.end().catch(() => {});
  }
  console.log(`\n${failed === 0 ? "✅" : "❌"} agent tripwires: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
