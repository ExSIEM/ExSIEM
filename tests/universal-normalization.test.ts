/**
 * Universal normalization — every ingest path stores the ECS tree.
 *
 * Before this round, normalizeLog() ran ONLY on the two /api/siem/log-sources
 * push endpoints; syslog, agent, OTLP, and the main /api/logs/ingest stored
 * normalized_payload = NULL, and the parser's detection-fields sweep
 * (eventId/processName/commandLine/httpStatus/…) was computed then DISCARDED.
 * Now normalizeParsedLine() builds the tree from the parser's already-extracted
 * output (no raw re-scan) inside gateLog (all HTTP/agent/OTLP/batch paths) and
 * inside the syslog Piscina worker.
 *
 * Contract under test:
 *   1. gateLog attaches normalizedPayload on stored, parsed lines
 *   2. the syslog worker attaches normalizedPayload per entry
 *   3. the parser fields map lands in the tree (winlog.event_id, http.*, url.*)
 *   4. winlog{} is NOT fabricated for non-Windows lines (bare hostname)
 *   5. NORMALIZE_HOT_PATH=off restores the old NULL behavior (subprocess)
 *   6. toOcsf() exports the richer entities when the tree is present
 *
 * Run: npx tsx tests/universal-normalization.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://postgres@127.0.0.1:5433/exsiem_test_unused";
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { spawnSync } from "child_process";
import { fileURLToPath } from "url";
import { normalizeParsedLine } from "../server/logNormalizer";
import { parseLogLine } from "../server/logParsers";
import { toOcsf } from "../server/ocsf";
import syslogWorker from "../server/syslogWorker";

const THIS_FILE = fileURLToPath(import.meta.url);
let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅ " + m); } else { failed++; console.log("  ❌ " + m); } };

const WIN_4625 = "EventID=4625 LogonType=3 TargetUserName=administrator SubjectUserName=SYSTEM IpAddress=203.0.113.5 Status=0xC000006D An account failed to log on";
const NGINX = '192.168.1.10 - - [21/Jul/2026:14:01:02 +0000] "GET /admin/config.php HTTP/1.1" 403 154 "-" "Mozilla/5.0"';
const FORTINET = 'date=2026-07-21 time=14:01:02 devname="FGT-EDGE" logid="0000000013" type="traffic" level="notice" srcip=10.1.1.50 dstip=8.8.8.8 srcport=51000 dstport=443 action="deny" policyid=42';

// ── Child mode (test 5) ──────────────────────────────────────────────────────
if (process.env.NORM_TEST_CHILD === "off") {
  const p: any = parseLogLine(WIN_4625);
  const np = normalizeParsedLine(p);
  if (np !== undefined) { console.error("child-off: expected undefined normalizedPayload with NORMALIZE_HOT_PATH=off"); process.exit(1); }
  process.exit(0);
}

async function main() {
  console.log("\n── 1. gateLog attaches the ECS tree on stored parsed lines ──");
  {
    const { gateLog } = await import("../server/logGate");
    const gate = await gateLog(WIN_4625, "dc01", "warn", "authentication", undefined);
    ok(gate.action === "store", "4625 line stores");
    const np: any = gate.normalizedPayload;
    ok(!!np, "GateResult.normalizedPayload populated");
    ok(np?.winlog?.event_id === 4625, "winlog.event_id = 4625 (fields map reached the tree)");
    ok(np?.event?.action === "logon-failed" && np?.event?.outcome === "failure", "event.action/outcome inferred from the event id");
    ok(np?.user?.target?.name === "administrator", "user.target.name from the fields sweep");
  }

  console.log("\n── 2. Syslog worker attaches the tree per entry ──");
  {
    const entries = syslogWorker({ lines: [`<134>Jul 21 14:01:02 web01 ${NGINX}`], sourceIp: "10.0.0.9" });
    ok(entries.length === 1 && entries[0].parsedOk, "worker parsed the line");
    const np: any = entries[0].normalizedPayload;
    ok(!!np, "WorkerEntry.normalizedPayload populated");
    ok(np?.http?.response?.status_code === 403 && np?.http?.request?.method === "GET", "http.* from the fields sweep");
    ok(np?.url?.original === "/admin/config.php", "url.original from the fields sweep");
    // fastLane must not pay for normalization
    const fast = syslogWorker({ lines: [`<134>Jul 21 14:01:02 web01 ${NGINX}`], sourceIp: "10.0.0.9", fastLane: true });
    ok(fast[0].normalizedPayload === undefined, "fastLane entries skip normalization entirely");
  }

  console.log("\n── 3. Result parity: tree mirrors what the parser extracted ──");
  {
    const p: any = parseLogLine(FORTINET);
    const np: any = normalizeParsedLine(p);
    ok(np?.source?.ip === p.sourceIp && np?.destination?.ip === p.destinationIp, "source/destination.ip mirror parser columns");
    ok(np?.event?.action === "block", "event.action mirrors the normalized parser action");
    // Pin the RELATIONSHIP, not the spelling. 2.1393.0 case-folds the ECS
    // hostname paths on purpose — one machine seen by three sensors was two
    // assets — and leaves the parser's own flat column untouched
    // (tests/one-entity-one-spelling-where-the-spec-says-so.test.ts is the
    // authority). That release updated four tests to match and missed this one,
    // which still demanded "FGT-EDGE" and so went red on a correct fold. Both
    // halves of the rule are asserted here, so neither a fold nor its removal
    // can pass unnoticed.
    ok(np?.host?.name === p.hostname?.toLowerCase(), `host.name is the parser hostname, case-folded (${np?.host?.name})`);
    ok(p.hostname === "FGT-EDGE", "…and the parser's own flat hostname column keeps the vendor's casing");
  }

  console.log("\n── 4. winlog{} never fabricated for non-Windows lines ──");
  {
    const p: any = parseLogLine(FORTINET);
    const np: any = normalizeParsedLine(p);
    ok(np && np.winlog === undefined, "firewall line has NO winlog section (bare hostname is not a Windows signal)");
    const sshd: any = normalizeParsedLine(parseLogLine("<34>Jul 21 14:30:00 host-A sshd[777]: Failed password for invalid user root from 203.0.113.77 port 4242 ssh2"));
    const sshdParsed: any = parseLogLine("<34>Jul 21 14:30:00 host-A sshd[777]: Failed password for invalid user root from 203.0.113.77 port 4242 ssh2");
    ok(sshd && sshd.winlog === undefined && sshd.host?.name === sshdParsed.hostname?.toLowerCase(),
      `sshd auth line: host.name yes (${sshd?.host?.name}), winlog no`);
  }

  console.log("\n── 5. NORMALIZE_HOT_PATH=off restores NULL behavior (subprocess) ──");
  {
    const r = spawnSync("npx", ["tsx", THIS_FILE], {
      env: { ...process.env, NORM_TEST_CHILD: "off", NORMALIZE_HOT_PATH: "off" },
      encoding: "utf8", timeout: 120_000,
    });
    ok(r.status === 0, "off-mode child passed" + (r.status === 0 ? "" : " — " + ((r.stdout || "") + (r.stderr || "")).slice(-500)));
  }

  console.log("\n── 6. OCSF export carries the richer entities ──");
  {
    const p: any = parseLogLine(NGINX);
    const np = normalizeParsedLine(p);
    const ev: any = toOcsf({
      id: "t1", timestamp: new Date(), source: "web01", level: "warn", category: "web",
      message: p.message, sourceIp: p.sourceIp, port: p.port, normalizedPayload: np,
    } as any);
    ok(ev.url?.url_string === "/admin/config.php", "OCSF url.url_string from the ECS tree");
    ok(ev.http_response?.code === 403, "OCSF http_response.code from the ECS tree");
    const bare: any = toOcsf({ id: "t2", timestamp: new Date(), source: "s", level: "info", category: "general", message: "m" } as any);
    ok(bare.url === undefined && bare.process === undefined, "no tree → no fabricated OCSF entities (backward compatible)");
  }

  console.log("\n═══════════════════════════════════════════");
  console.log(`  universal-normalization: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════");
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
