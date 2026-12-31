/** ExSIEM — release regression test. */
/**
 * Two things a simulated company's ordinary traffic set off once its alerts
 * reached SOAR (found by streaming ./generate_seclogs into a live server):
 *
 *   1. A playbook watchlisted the organisation's own workstation. The
 *      add_to_watchlist step, given no `ioc`, took the alert's sourceIp — and on
 *      a beacon, a phishing click or an indicator hit the source is the
 *      company's own host (10.10.1.174). Recorded as a threat indicator, every
 *      ordinary line that host wrote raised "IOC Match", and the unattended
 *      "Threat Hunt — IOC Campaign Sweep" — which watchlists on those alerts —
 *      could record it again. "Network Anomaly Investigation" names its step
 *      "Add Suspicious Destination to Watchlist" and recorded the source. The
 *      pipeline also falls back to the HOSTNAME for sourceIp, stored as an IP.
 *      Now a step with no ioc records the alert's party outside the
 *      organisation (watchlistAddressOf), or nothing; an author's own ioc wins.
 *
 *   2. Windows Update was "SolarWinds-style beaconing". The supply-chain
 *      detector counted every request to a host matching `update.`, `cdn.`,
 *      `telemetry.` … and five was the bar, so any network with Windows on it
 *      raised a critical "[Supply Chain] Suspicious beaconing pattern to
 *      CDN-like host: update.microsoft.com" within minutes. A vendor's own
 *      namespace no longer counts; an attacker's look-alike still does.
 *
 * Pure checks always run; the step itself runs through executePlaybook against
 * a live database (CI provides one).
 *
 *   DATABASE_URL=… npx tsx tests/a-playbook-never-watchlists-the-organisations-own-host.test.ts
 */
import { requireLiveDb } from "./_require-live-db";
import { randomUUID } from "node:crypto";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-at-least-16-chars";
const LIVE = requireLiveDb("a playbook never watchlists the organisation's own host (the executed step)");
if (!LIVE) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const { watchlistAddressOf } = await import("../server/soarEngine");
const { OUT_OF_BOX_PLAYBOOKS } = await import("../server/outOfBoxPlaybooks");
const { isBeaconCandidateHost } = await import("../server/supplyChainMonitor");

console.log("\n1. The address a watchlist step with no ioc records");
const beacon = { sourceIp: "10.10.1.174", source_ip: "10.10.1.174", hostname: "wks-0104", network_destination: "203.0.113.250" };
ok(watchlistAddressOf(beacon) === "203.0.113.250", `a workstation beaconing out: the destination, not the workstation (${watchlistAddressOf(beacon)})`);
ok(watchlistAddressOf({ sourceIp: "198.51.100.23", network_destination: "10.30.0.5" }) === "198.51.100.23", "an attack from outside: its source");
ok(watchlistAddressOf({ sourceIp: "8.8.4.4" }) === "8.8.4.4", "a public address is outside");
ok(watchlistAddressOf({ sourceIp: "10.10.1.174", network_destination: "10.20.0.10" }) === undefined, "both ends inside: nothing");
ok(watchlistAddressOf({ sourceIp: "dc-01", source_ip: "dc-01" }) === undefined, "a hostname (the pipeline's fallback when a line has no address) is not an address");
for (const own of ["192.168.4.20", "172.20.1.1", "127.0.0.1", "169.254.169.254", "100.72.0.9", "fd12:3456::1", "fe80::1", "0.0.0.0", "224.0.0.251"])
  ok(watchlistAddressOf({ sourceIp: own }) === undefined, `${own} is the organisation's own (or no host's)`);
ok(watchlistAddressOf({ sourceIp: "10.0.0.4", destinationIp: "2001:db8::7" }) === "2001:db8::7", "documentation ranges stand for the internet (generated estates use them)");
ok(watchlistAddressOf(undefined) === undefined && watchlistAddressOf({}) === undefined, "no alert data: nothing");

console.log("\n2. The shipped playbooks that watchlist an address without naming one");
const shipped = OUT_OF_BOX_PLAYBOOKS as any[];
const ipSteps = shipped.flatMap((p: any) => (p.steps ?? []).filter((s: any) => s.actionType === "add_to_watchlist"
  && String(s.actionConfig?.iocType ?? "ip").toLowerCase() === "ip" && !s.actionConfig?.ioc).map((s: any) => `${p.name}: ${s.name}`));
ok(ipSteps.length >= 3, `found them (${ipSteps.join("; ")})`);
ok(ipSteps.some((s) => /Threat Hunt/.test(s)) && ipSteps.some((s) => /Suspicious Destination/.test(s)),
  "…including the unattended Threat Hunt sweep and Network Anomaly's \"Suspicious Destination\" step, which these now serve");

console.log("\n3. What the beaconing detection counts");
for (const h of ["update.microsoft.com", "ctldl.windowsupdate.com", "settings-win.data.microsoft.com", "telemetry.mozilla.org", "swcdn.apple.com", "update.googleapis.com.", "UPDATE.MICROSOFT.COM"])
  ok(!isBeaconCandidateHost(h), `${h}: the vendor's own service`);
for (const h of ["update.avsvmcloud.com", "cdn.secure-update42.top", "update.microsoft.com.evil-cdn.top", "update-microsoft.com.cdn7.example", "telemetry.blob.core.windows.net", "cdn3.d1abc.cloudfront.net", "update.storage.googleapis.com"])
  ok(isBeaconCandidateHost(h), `${h}: counts (not a vendor's own namespace)`);
ok(!isBeaconCandidateHost("intranet.corp.example"), "a host that looks like no update channel never counted");
ok(!isBeaconCandidateHost("cdn.internal.example", new Set(["cdn.internal.example"])), "the tenant's allowlist still applies");

if (LIVE) {
  console.log("\n4. The step, executed (executePlaybook against the database)");
  const TENANT = "aaaa3333-watchlist-own-host-tst";
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { executePlaybook } = await import("../server/soarEngine");
  const rows = async (q: any) => ((await db.execute(q)) as any).rows as any[];
  const cleanup = async () => {
    for (const t of ["ioc_entries", "soar_playbook_executions"]) await db.execute(sql.raw(`DELETE FROM ${t} WHERE tenant_id='${TENANT}'`)).catch(() => {});
    await db.execute(sql.raw(`DELETE FROM soar_playbook_steps WHERE playbook_id IN (SELECT id FROM soar_playbooks WHERE tenant_id='${TENANT}')`)).catch(() => {});
    await db.execute(sql.raw(`DELETE FROM soar_playbooks WHERE tenant_id='${TENANT}'`)).catch(() => {});
  };
  try {
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'watchlist own host', 't@test') ON CONFLICT (id) DO NOTHING`);
    await cleanup();
    const mk = async (config: any): Promise<string> => {
      const id = randomUUID();
      await db.execute(sql`INSERT INTO soar_playbooks (id, name, category, trigger_type, is_enabled, requires_approval, cooldown_minutes, tenant_id)
        VALUES (${id}, ${"watchlist " + id.slice(0, 8)}, 'test', 'manual', true, false, 0, ${TENANT})`);
      await db.execute(sql`INSERT INTO soar_playbook_steps (id, playbook_id, step_order, name, action_type, action_config, on_failure)
        VALUES (${randomUUID()}, ${id}, 1, 'Add to Watchlist', 'add_to_watchlist', ${JSON.stringify(config)}::jsonb, 'stop')`);
      return id;
    };
    const iocs = async () => (await rows(sql`SELECT value FROM ioc_entries WHERE tenant_id = ${TENANT} ORDER BY value`)).map((r) => r.value);
    const stepOut = async (execId: string) => {
      const [e] = await rows(sql`SELECT status, execution_log FROM soar_playbook_executions WHERE id = ${execId}`);
      const log = Array.isArray(e?.execution_log) ? e.execution_log : [];
      return { status: e?.status, output: log.find((l: any) => l?.output)?.output ?? log[log.length - 1] ?? null };
    };

    const pb = await mk({ iocType: "ip", confidence: 90 });
    const r1 = await executePlaybook(pb, null, "alert_based", undefined, undefined, beacon);
    ok((await iocs()).join() === "203.0.113.250", `a beacon alert records the destination, not the workstation (indicators: ${(await iocs()).join(", ") || "none"})`);

    const r2 = await executePlaybook(pb, null, "alert_based", undefined, undefined, { sourceIp: "10.10.1.208", hostname: "wks-0107", network_destination: "10.20.0.10" });
    const s2 = await stepOut(r2?.id ?? r2?.executionId);
    ok((await iocs()).join() === "203.0.113.250", "an alert between two of its own hosts records nothing");
    ok(s2.status === "completed" && JSON.stringify(s2.output ?? {}).includes("watchlist_skipped"),
      `…and says so, without failing the run (${s2.status}: ${JSON.stringify(s2.output ?? {}).slice(0, 160)})`);

    await executePlaybook(pb, null, "alert_based", undefined, undefined, { sourceIp: "file-01", source_ip: "file-01" });
    ok(!(await iocs()).includes("file-01"), "a hostname in sourceIp is never stored as an IP indicator");

    const named = await mk({ ioc: "10.10.1.50", iocType: "ip", confidence: 70 });
    await executePlaybook(named, null, "manual", undefined, undefined, beacon);
    ok((await iocs()).includes("10.10.1.50"), "an address the author named is recorded, inside or not — their call");
    void r1;
  } catch (e: any) {
    ok(false, `the executed step runs (${e?.message ?? e})`);
  } finally {
    await cleanup();
    await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`).catch(() => {});
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a playbook never watchlists the organisation's own host: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
process.exit(0);
