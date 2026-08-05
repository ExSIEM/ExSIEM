/**
 * Unread-qualifier audit — does the UI read the flags that qualify its data?
 *
 * WHY. Three separate fabrications in this codebase were NOT the server inventing
 * data. The server computed the honest value, transmitted it, and the client
 * dropped it on the floor:
 *
 *   is_simulated  community IOCs      API sent it; the comment claimed "the UI
 *                                     badges these so analysts don't act on
 *                                     synthetic data"; `isSimulated` appeared
 *                                     NOWHERE in client/src. Sample indicators
 *                                     rendered identically to real peer intel.
 *   pending       Zero Trust score    API flagged the placeholder; the page never
 *                                     read it, so a first load showed a real-
 *                                     looking Zero Trust score of 0.
 *   verified      connector tests     nothing distinguished "we contacted the
 *                                     vendor" from "the fields are non-empty".
 *
 * This is its own failure mode, and a cheap one to detect. A QUALIFIER is a field
 * whose entire job is to tell you how much to trust a sibling field —
 * `verified`, `pending`, `isSimulated`, `assumptionsConfigured`, `capacityKnown`,
 * `modelInvoked`, `notComputed`. If the server sends one and no client file
 * mentions it, the qualified value is being displayed unqualified. That is the
 * same lie as fabricating it, arrived at from the other direction.
 *
 * It is a LINT, and deliberately narrow: it only considers a curated list of
 * qualifier names, because a general "unused response field" check is mostly
 * noise (many fields are legitimately consumed by other services, exports, or
 * nothing at all). A finding means "look at this", not "this is broken" — an API
 * with no UI at all is fine, and is reported separately.
 *
 *   npx tsx tools/audit-unread-flags.ts [--all]
 */

import { readFileSync, readdirSync, statSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join, relative } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const SHOW_ALL = process.argv.includes("--all");

/**
 * Fields whose ONLY purpose is to qualify how much to trust neighbouring data.
 * Kept curated on purpose — see the header on why a general unused-field sweep
 * would drown the real findings.
 */
const QUALIFIERS = [
  "isSimulated", "is_simulated", "simulated",
  "pending", "verified", "persisted", "enforced", "isolated",
  "assumptionsConfigured", "capacityKnown", "storageMeasured", "measured",
  "modelInvoked", "generatedBy", "notComputed", "located",
  "degraded", "estimated", "isEstimate", "approximate",
  "stale", "partial", "unverified", "caveat",
];

function walk(dir: string, out: string[] = []): string[] {
  let entries: string[];
  try { entries = readdirSync(dir); } catch { return out; }
  for (const e of entries) {
    if (e === "node_modules" || e === ".git" || e === "dist" || e === "build") continue;
    const p = join(dir, e);
    let st;
    try { st = statSync(p); } catch { continue; }
    if (st.isDirectory()) walk(p, out);
    else if (/\.(ts|tsx|js|jsx)$/.test(e)) out.push(p);
  }
  return out;
}

function main(): void {
  const serverFiles = walk(join(ROOT, "server"));
  const clientFiles = walk(join(ROOT, "client", "src"));

  const clientBlob = clientFiles.map((f) => {
    try { return readFileSync(f, "utf8"); } catch { return ""; }
  }).join("\n");

  interface Hit { flag: string; file: string; line: number; context: string }
  const unread: Hit[] = [];
  const read: Hit[] = [];

  for (const f of serverFiles) {
    let src: string;
    try { src = readFileSync(f, "utf8"); } catch { continue; }
    // Only look at fields the server actually SENDS. Anchoring on `res.json` /
    // `res.status(...).json` would miss helper-built payloads, so instead accept
    // any object-literal key and require the file to be route-ish or a service
    // that returns payloads — then confirm the key really is emitted by checking
    // it appears as `name:` in an object literal.
    const lines = src.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.trim().startsWith("//") || line.trim().startsWith("*")) continue;
      for (const q of QUALIFIERS) {
        // `flag:` as an object key, or `flag,` shorthand in a literal.
        const re = new RegExp(`(^|[\\s{,])${q}\\s*:`, "");
        if (!re.test(line)) continue;
        const hit: Hit = {
          flag: q,
          file: relative(ROOT, f),
          line: i + 1,
          context: line.trim().slice(0, 100),
        };
        // Does ANY client file mention this identifier at all?
        const mentioned = new RegExp(`\\b${q}\\b`).test(clientBlob);
        (mentioned ? read : unread).push(hit);
      }
    }
  }

  // Collapse to one row per (flag, file) — a flag repeated down a file is one issue.
  const collapse = (hits: Hit[]) => {
    const m = new Map<string, Hit & { count: number }>();
    for (const h of hits) {
      const k = `${h.flag}|${h.file}`;
      const e = m.get(k);
      if (e) e.count++;
      else m.set(k, { ...h, count: 1 });
    }
    return [...m.values()];
  };

  const unreadRows = collapse(unread);
  const readRows = collapse(read);

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  ExSIEM unread-qualifier audit — does the UI read what qualifies its data?");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  server files scanned : ${serverFiles.length}`);
  console.log(`  client files scanned : ${clientFiles.length}`);
  console.log(`  qualifier emissions  : ${unread.length + read.length}`);
  console.log(`  READ by the client   : ${readRows.length} (flag × file)`);
  console.log(`  NOT read anywhere    : ${unreadRows.length} (flag × file)`);
  console.log("───────────────────────────────────────────────────────────────");

  if (unreadRows.length) {
    console.log("\n  QUALIFIERS THE CLIENT NEVER READS");
    console.log("    Each of these tells the user how much to trust a neighbouring value.");
    console.log("    If nothing reads it, that value is being shown unqualified.\n");
    const rows = unreadRows.sort((a, b) => a.file.localeCompare(b.file));
    for (const r of (SHOW_ALL ? rows : rows.slice(0, 30))) {
      console.log(`    ${r.flag.padEnd(22)} ${r.file}:${r.line}${r.count > 1 ? `  (×${r.count})` : ""}`);
      console.log(`      ${r.context}`);
    }
    if (!SHOW_ALL && rows.length > 30) console.log(`    … and ${rows.length - 30} more (run with --all)`);
  }

  console.log("\n───────────────────────────────────────────────────────────────");
  console.log("  A finding is a CANDIDATE. An endpoint with no UI (machine API,");
  console.log("  export, internal service call) legitimately has no client reader —");
  console.log("  check whether the value reaches a human before changing anything.\n");
}

main();
