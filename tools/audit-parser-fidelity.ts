/**
 * Parser fidelity audit — does the field that makes an event ACTIONABLE survive
 * parsing?
 *
 * WHY. Three separate defects this session were the same bug in different
 * parsers, and each was found by accident:
 *
 *   sysmon      truncated "sc.exe stop WinDefend" to "sc.exe" (a field-boundary
 *               regex accepted any word + space), so the service-stop rule could
 *               never see the command.
 *   crowdstrike built its message without DetectName — WHAT FALCON FOUND — so a
 *               Falcon "Ransomware" detection matched 0 of ~1,800 rules.
 *   windows     dropped the 4672 PrivilegeList and the 4776 status code, leaving
 *               a successful NTLM validation BYTE-IDENTICAL to a failed one.
 *
 * The correlation engine matches on `message`. So a parser that drops a
 * discriminating value is a SILENT DETECTION BLACKOUT: ingest looks healthy,
 * dashboards fill, rules are "loaded", and nothing can ever fire. No throughput
 * number, efficacy score or false-positive rate reveals it — efficacy only covers
 * lines someone thought to write down, and the FP benchmark measures the opposite
 * direction.
 *
 * WHAT IT CHECKS. For every line in tests/fixtures/parser-corpus (~2,700 real
 * vendor formats), it extracts values from the RAW line that are security-
 * discriminating by construction, then asserts each one survives into the parsed
 * `message` or `fields`:
 *
 *   verdict     blocked / denied / prevented / quarantined / allowed / success…
 *   status      an explicit error/status code (0xC000006A, "Error Code: 5")
 *   command     the argv after CommandLine= / cmd= / COMMAND=
 *   detection   DetectName / ThreatName / SignatureName / AlertName
 *   privilege   Se*Privilege names
 *   hash        sha256 / sha1 / md5
 *
 * These are not stylistic preferences: each is the value a rule must read to tell
 * a benign occurrence of an event from a malicious one.
 *
 * It is a LINT over a heuristic extraction, so a finding is a candidate for
 * review, not proof — some parsers legitimately relocate a value into a typed
 * column (action, iocs) rather than the message, and the checker looks there too.
 * Confirm anything it reports by hand before changing a parser.
 *
 *   npx tsx tools/audit-parser-fidelity.ts [--all] [--kind=command]
 */

import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { randomBytes } from "crypto";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CORPUS_DIR = join(__dirname, "..", "tests", "fixtures", "parser-corpus");
const SHOW_ALL = process.argv.includes("--all");
const KIND_FILTER = (process.argv.find((a) => a.startsWith("--kind=")) ?? "").split("=")[1];

type Kind = "verdict" | "status" | "command" | "detection" | "privilege" | "hash";

interface Loss { label: string; parser: string; kind: Kind; value: string; message: string }

/** Values that a detection rule must be able to read, pulled from the RAW line. */
function discriminators(raw: string): Array<{ kind: Kind; value: string }> {
  const out: Array<{ kind: Kind; value: string }> = [];
  const add = (kind: Kind, v?: string | null) => {
    const s = (v ?? "").trim();
    if (s && s.length >= 3 && s.length <= 120) out.push({ kind, value: s });
  };

  // The argv is the payload of every process-execution detection.
  // Stop at the next ` key=` token: in key=value syslog the old greedy capture
  // swallowed the whole remainder of the line, so a kv record that faithfully
  // preserved `cmd=data` was reported as dropping "data connection=… msg=…".
  add("command", /(?:CommandLine|cmd|COMMAND)["']?\s*[=:]\s*["']?([^"'<\r\n]{4,120}?)(?=\s+[\w.-]+\s*=|["'<\r\n]|$)/i.exec(raw)?.[1]);
  // What the security product itself concluded.
  // Same greedy-capture trap as the command pattern: in colon-separated syslog
  // the value ran on into the NEXT field, so a parser that preserved
  // "Artemis!A1B2C3D4E5F6" verbatim was reported as dropping
  // "Artemis!A1B2C3D4E5F6 ThreatType: trojan ThreatActionTaken: C".
  add("detection", /(?:DetectName|ThreatName|SignatureName|AlertName|MalwareName|RuleName|alertRuleName)["']?\s*[=:]\s*["']?([^"',<\r\n]{3,80}?)(?=\s+[A-Za-z][\w.-]*\s*[=:]|["',<\r\n]|$)/i.exec(raw)?.[1]);
  // Success vs failure is frequently the ONLY difference between two identical events.
  add("status", /(?:Error\s*Code|ErrorCode|Status|ResultCode|resultType)["']?\s*[=:]\s*["']?(0x[0-9A-Fa-f]{2,8}|\d{1,10})/i.exec(raw)?.[1]);
  // Windows privilege names — the whole signal of a 4672.
  add("privilege", /\b(Se[A-Za-z]+Privilege)\b/.exec(raw)?.[1]);
  // File hashes are the pivot for IOC matching — but ONLY when the line says
  // the hex IS a hash. A bare 32/64-hex run also spells a Docker container id,
  // an AWS request id, a GuardDuty finding id, a ServiceNow sys_id and an Entra
  // correlation id; the first version of this check reported all five as
  // "dropped hashes", and acting on those findings would have MANUFACTURED
  // threat-intel IOCs out of opaque identifiers — the exact failure this audit
  // exists to prevent. Require a hash-naming key next to the value.
  add("hash", /(?:"?(?:sha256|sha_?256|sha1|sha_?1|md5|imphash|filehash|file_?hash|hash|checksum)"?\s*[=:]\s*"?)([0-9a-fA-F]{32,64})\b/i.exec(raw)?.[1]);
  // An explicit allow/deny verdict.
  // A verdict WORD, not a field NAME. Cloudflare Access sends `"Allowed":false`
  // — the key spells a verdict while the value says the opposite, and matching
  // the key reported a correctly-denied login as having lost an "Allowed"
  // verdict. Reject a match immediately followed by a key separator.
  add("verdict", /\b(blocked|denied|prevented|quarantined|rejected|dropped|permitted|allowed)\b(?!["']?\s*[=:])/i.exec(raw)?.[1]);
  return out;
}

/**
 * Verdicts are CANONICALISED by the parsers (normalizeAction: "Blocked" → "block",
 * "Quarantined" → "quarantine"), so a literal substring test reports a value as
 * lost when it was faithfully preserved in the `action` column. The first run of
 * this audit did exactly that and produced 1,276 verdict "losses" that were almost
 * entirely the checker's fault. Compare buckets, not spellings.
 */
const VERDICT_BUCKET: Record<string, string> = {
  blocked: "block", denied: "block", prevented: "block", rejected: "block", dropped: "block",
  quarantined: "quarantine",
  permitted: "allow", allowed: "allow",
};
function verdictPreserved(rawWord: string, p: any): boolean {
  const want = VERDICT_BUCKET[rawWord.toLowerCase()];
  if (!want) return false;
  const act = String(p?.action ?? "").toLowerCase();
  if (!act) return false;
  // The engine's own canonical buckets, plus the near-synonyms parsers emit.
  if (act === want) return true;
  if (want === "block" && /^(block|deny|denied|blocked|drop|reject|prevent)/.test(act)) return true;
  if (want === "allow" && /^(allow|permit|accept|pass)/.test(act)) return true;
  if (want === "quarantine" && /^(quarantine|isolate|contain)/.test(act)) return true;
  // A "detect" verdict is a legitimate re-classification of a reported-but-not-
  // mitigated event, not a loss (see the CrowdStrike detect-only case).
  if (act.startsWith("detect")) return true;
  return false;
}

/**
 * Discriminators are pulled from the RAW line, so a value inside a JSON document
 * still carries JSON escaping: CommandLine "C:\\Users\\..." reads out of the raw
 * text with DOUBLED backslashes, while the parser writes the decoded single-
 * backslash form into the message. A literal substring test therefore reported
 * CrowdStrike's argv as dropped when the parser had preserved it verbatim.
 * Collapse backslash runs on BOTH sides so escaping depth never decides a
 * finding — path separators are the only thing affected, and a rule matching
 * `\Users\` matches either depth in practice.
 */
function unescapeDepth(s: string): string {
  return s.replace(/\\{2,}/g, "\\");
}

/** Everything a rule could read: the message plus typed columns and fields. */
function searchable(p: any): string {
  const parts = [
    p?.message, p?.action, p?.application, p?.user, p?.hostname,
    p?.sourceIp, p?.destinationIp, String(p?.port ?? ""),
    JSON.stringify(p?.fields ?? {}), (p?.iocs ?? []).join(" "),
  ];
  return unescapeDepth(parts.filter(Boolean).join(" ").toLowerCase());
}

async function main(): Promise<void> {
  const { parseLogLine } = await import("../server/logParsers");

  const cases: Array<{ label: string; line: string }> = [];
  for (const f of readdirSync(CORPUS_DIR).filter((x) => x.endsWith(".json"))) {
    let data: any;
    try { data = JSON.parse(readFileSync(join(CORPUS_DIR, f), "utf8")); } catch { continue; }
    if (!Array.isArray(data)) continue;
    for (const c of data) if (c?.line) cases.push({ label: c.label ?? f, line: c.line });
  }

  // `gen-*` entries are AUTO-GENERATED parser-coverage stubs, not real vendor
  // output: they exist to prove a parser is reachable, and their bodies contain
  // filler tokens. Measuring fidelity against them produced 2,232 of 2,271
  // "losses" — 98% noise that would have buried the 39 findings that matter. They
  // are excluded from the headline and counted separately, because a stub losing a
  // value says nothing about the parser's behaviour on real input.
  const SYNTH = (l: string) => /^gen-/.test(l);
  const synthetic = cases.filter((c) => SYNTH(c.label)).length;
  {
    // keep both sets; the loop below skips synthetic unless --include-synthetic
  }
  const includeSynthetic = process.argv.includes("--include-synthetic");
  if (!includeSynthetic) {
    for (let i = cases.length - 1; i >= 0; i--) if (SYNTH(cases[i].label)) cases.splice(i, 1);
    console.log(`  (excluded ${synthetic} synthetic gen-* coverage stubs; --include-synthetic to keep)`);
  }

  const losses: Loss[] = [];
  let checked = 0, withDisc = 0;

  for (const c of cases) {
    let p: any;
    try { p = parseLogLine(c.line); } catch { continue; }
    if (!p) continue;
    checked++;
    const disc = discriminators(c.line);
    if (!disc.length) continue;
    withDisc++;
    const hay = searchable(p);
    for (const d of disc) {
      if (KIND_FILTER && d.kind !== KIND_FILTER) continue;
      if (d.kind === "verdict" && verdictPreserved(d.value, p)) continue;
      const needle = unescapeDepth(d.value.toLowerCase());
      // A value counts as preserved if it appears anywhere a rule can read, or if
      // a meaningful prefix does (parsers legitimately truncate long argv).
      const head = needle.slice(0, Math.max(12, Math.floor(needle.length * 0.6)));
      if (hay.includes(needle) || hay.includes(head)) continue;
      losses.push({ label: c.label, parser: p.parserUsed ?? "?", kind: d.kind, value: d.value, message: String(p.message ?? "").slice(0, 90) });
    }
  }

  const byKind = new Map<Kind, Loss[]>();
  for (const l of losses) { const a = byKind.get(l.kind) ?? []; a.push(l); byKind.set(l.kind, a); }

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  ExSIEM parser fidelity audit — does the deciding field survive?");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  corpus lines parsed          : ${checked}`);
  console.log(`  lines with a discriminator   : ${withDisc}`);
  console.log(`  DISCRIMINATORS DROPPED       : ${losses.length}`);
  console.log("───────────────────────────────────────────────────────────────");

  for (const [kind, list] of [...byKind.entries()].sort((a, b) => b[1].length - a[1].length)) {
    console.log(`\n  ${kind.toUpperCase()}  (${list.length})`);
    // Group by parser: one parser losing a whole class is the actionable unit.
    const byParser = new Map<string, Loss[]>();
    for (const l of list) { const a = byParser.get(l.parser) ?? []; a.push(l); byParser.set(l.parser, a); }
    const rows = [...byParser.entries()].sort((a, b) => b[1].length - a[1].length);
    for (const [parser, ls] of (SHOW_ALL ? rows : rows.slice(0, 12))) {
      console.log(`    ${String(ls.length).padStart(4)}  ${parser}`);
      console.log(`          e.g. ${ls[0].label}: dropped "${ls[0].value.slice(0, 60)}"`);
      console.log(`               message → ${ls[0].message}`);
    }
    if (!SHOW_ALL && rows.length > 12) console.log(`    … and ${rows.length - 12} more parser(s)`);
  }

  console.log("\n───────────────────────────────────────────────────────────────");
  console.log("  A finding is a CANDIDATE, not a proven defect: some parsers put a");
  console.log("  value in a typed column rather than the message (this checks those");
  console.log("  too), and some drops are deliberate. Confirm by hand, then pin the");
  console.log("  fix with a fixture in tests/rule-fixtures.ts so it cannot return.\n");
}

main().catch((e) => { console.error(e); process.exit(1); });
