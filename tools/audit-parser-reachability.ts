/**
 * Parser reachability audit — can this parser EVER fire on real vendor output?
 *
 * WHY. Building the AI control-plane ingest turned up a class of defect worse
 * than a parser that drops a field: a parser that can never run at all. Every
 * "AI platform" parser in the tree was gated on an INVENTED id prefix —
 * `account_id=BDR-`, `resource_id=AOA-`, `project_id=VAI-`, `org_id=OAI-` — that
 * no platform emits. Real AWS account ids are 12 digits. Real Azure resource ids
 * are `/subscriptions/<guid>/resourceGroups/…`. Real GCP project ids are
 * lowercase-alphanumeric. So a genuine Bedrock ModelInvocationLog fell straight
 * through to the generic `json` fallback while the product listed Bedrock
 * support, and the parser's own corpus stub — written to the same invented
 * shape — passed happily.
 *
 * That is the trap: a synthetic fixture built FROM the gate can never disprove
 * the gate. Coverage counts, parser-universe tests and the fidelity audit all
 * stayed green, because each of them measures a parser against input shaped like
 * what the parser expects. Only comparing the gate against the OUTSIDE WORLD
 * catches it, and nothing did that.
 *
 * WHAT IT CHECKS. Each parser's gate is examined for literal tokens that no real
 * product emits, in three families:
 *
 *   invented-prefix   `/^XXX-/i.test(obj.some_id)` — a 2-4 letter uppercase
 *                     product-initialism prefix on an identifier. This is the
 *                     signature of a fixture author inventing an id scheme.
 *   corpus-only       a gate literal that appears NOWHERE except this file and
 *                     synthetic `gen-*` corpus entries.
 *   alert-flag        `vendor_alert=` / `<product>_alert=` style fields, which
 *                     are a fixture convention rather than a vendor's.
 *
 * A finding is a CANDIDATE. Some vendors really do prefix ids (Zendesk `zen-`,
 * Stripe `sk_`), so each has to be checked against that vendor's documented
 * format before changing anything. What the audit guarantees is that the
 * question gets ASKED — for 4,000 parsers nobody can ask it by hand.
 *
 *   npx tsx tools/audit-parser-reachability.ts [--all] [--kind=invented-prefix]
 */

import { readFileSync, readdirSync, existsSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const PARSERS = join(ROOT, "server", "logParsers.ts");
const CORPUS_DIR = join(ROOT, "tests", "fixtures", "parser-corpus");
const SHOW_ALL = process.argv.includes("--all");
const KIND_FILTER = (process.argv.find((a) => a.startsWith("--kind=")) ?? "").split("=")[1];

type Kind = "invented-prefix" | "corpus-only" | "alert-flag" | "mutually-exclusive";

interface Finding {
  kind: Kind;
  parser: string;
  token?: string;
  line: number;
  detail: string;
}

/** Nearest preceding `function parseX(` — the parser a gate line belongs to. */
function ownerAt(lines: string[], idx: number): string {
  for (let i = idx; i >= 0 && i > idx - 400; i--) {
    const m = /^(?:export )?function\s+(_?parse[A-Za-z0-9_]*)/.exec(lines[i]);
    if (m) return m[1];
  }
  return "?";
}

function main(): void {
  const src = [PARSERS, ...readdirSync(join(ROOT, "server", "parsers")).filter((f) => f.endsWith(".ts")).sort().map((f) => join(ROOT, "server", "parsers", f))]
    .map((f) => readFileSync(f, "utf8")).join("\n"); // barrel + mechanically-split packs
  const lines = src.split("\n");

  // Corpus text, split into REAL vendor samples and synthetic gen-* stubs. A
  // token that only ever appears in a stub is a token the outside world has
  // never been shown to produce.
  let realCorpus = "";
  let synthCorpus = "";
  if (existsSync(CORPUS_DIR)) {
    for (const f of readdirSync(CORPUS_DIR).filter((x) => x.endsWith(".json"))) {
      let data: any;
      try { data = JSON.parse(readFileSync(join(CORPUS_DIR, f), "utf8")); } catch { continue; }
      if (!Array.isArray(data)) continue;
      for (const c of data) {
        if (!c?.line) continue;
        if (/^gen-/.test(c.label ?? "")) synthCorpus += c.line + "\n";
        else realCorpus += c.line + "\n";
      }
    }
  }

  const findings: Finding[] = [];
  const seen = new Set<string>();
  const add = (f: Finding) => {
    const k = `${f.kind}|${f.parser}|${f.token}`;
    if (seen.has(k)) return;
    seen.add(k);
    findings.push(f);
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const t = line.trim();
    if (t.startsWith("//") || t.startsWith("*")) continue;

    // ── invented-prefix ───────────────────────────────────────────────────
    // Only counted when the prefix is REQUIRED, i.e. a negated test inside a
    // `return null` guard: `if (!obj?.x || !/^ABC-/i.test(obj.x)) return null;`
    //
    // The distinction is the whole difference between a proof and a guess. The
    // same token appearing as ONE ALTERNATIVE in a `(?:a|b|ABC-|d)` gate leaves
    // the parser perfectly reachable through a sibling branch, and the first
    // version of this audit conflated the two — reporting 751 "unreachable"
    // parsers when most of their gates also accepted plausible real tokens like
    // `operation=search` and `interface=Eth`. Overstating a finding count is
    // the same failure mode this tool exists to catch.
    // The HARD form is `if (!obj?.x || !/^ABC-/…) return null;` — an OR of
    // negations, i.e. BOTH are required. The `&&` form
    // (`if (!/^ABC-/… && !somethingElse) return null;`) is an AND of negations,
    // i.e. EITHER suffices, and leaves the parser reachable through the sibling.
    // Counting those would overstate again, by four.
    if (/return null/.test(line) && /\|\|\s*!\s*\/\^[A-Z]{2,4}-\//.test(line)) {
      for (const m of line.matchAll(/\|\|\s*!\s*\/\^([A-Z]{2,4})-\/i?\.test\(\s*([A-Za-z0-9_?.[\]"']+)/g)) {
        const token = `${m[1]}-`;
        // If a genuine product emits this prefix, it is a legitimate marker.
        if (realCorpus.includes(token)) continue;
        add({
          kind: "invented-prefix",
          parser: ownerAt(lines, i),
          token,
          line: i + 1,
          detail: `REQUIRES ${m[2]} to start with "${token}" — ${
            synthCorpus.includes(token) ? "a prefix present only in synthetic stubs" : "a prefix in no corpus sample at all"
          }. Any record without it is rejected outright.`,
        });
      }
    }

    // ── alert-flag ────────────────────────────────────────────────────────
    // `vendor_alert=` in a gate regex. Vendors emit severities and event types;
    // a boolean "<product>_alert" field is a fixture-writer's invention.
    for (const m of line.matchAll(/\b([a-z][a-z0-9_]{2,30}_alert)=/g)) {
      const token = m[1];
      if (realCorpus.includes(token)) continue;
      if (!/test\(|includes\(|match\(|RegExp/.test(line)) continue;
      add({
        kind: "alert-flag",
        parser: ownerAt(lines, i),
        token: `${token}=`,
        line: i + 1,
        detail: `gate lists "${token}=" among its accepted markers — a field shape no vendor documents (parser may still be reachable via a sibling alternative; review the gate)`,
      });
    }

    // ── corpus-only version pins ──────────────────────────────────────────
    // `<product>_version=` as a REQUIRED gate token. Real syslog rarely carries
    // one, and when the gate depends on it the parser only fires for the
    // fixture that invented it.
    for (const m of line.matchAll(/\b([a-z][a-z0-9_]{2,30}_version)=/g)) {
      const token = m[1];
      if (realCorpus.includes(token)) continue;
      if (!/test\(|includes\(|match\(|RegExp/.test(line)) continue;
      add({
        kind: "corpus-only",
        parser: ownerAt(lines, i),
        token: `${token}=`,
        line: i + 1,
        detail: `gate lists "${token}=" among its accepted markers — seen only in synthetic input (parser may still be reachable via a sibling alternative; review the gate)`,
      });
    }
  }

  findings.push(...auditMutuallyExclusiveGates(lines));

  const byKind = new Map<Kind, Finding[]>();
  for (const f of findings) {
    if (KIND_FILTER && f.kind !== KIND_FILTER) continue;
    const a = byKind.get(f.kind) ?? [];
    a.push(f);
    byKind.set(f.kind, a);
  }

  const total = [...byKind.values()].reduce((n, a) => n + a.length, 0);
  const parsersAffected = new Set([...byKind.values()].flat().map((f) => f.parser)).size;

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  ExSIEM parser reachability audit — can this parser ever fire?");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  gates inspected        : ${lines.length} source lines`);
  const hard = (byKind.get("invented-prefix") ?? []).length;
  console.log(`  PROVABLY GATED OUT     : ${hard}   (invented prefix is REQUIRED)`);
  console.log(`  review candidates      : ${total - hard}   (synthetic token among alternatives)`);
  const mutex = (byKind.get("mutually-exclusive") ?? []).length;
  console.log(`  MUTUALLY EXCLUSIVE     : ${mutex}   (marker gate + hard anchor on the RAW line)`);
  console.log(`  parsers affected       : ${parsersAffected}`);
  console.log("───────────────────────────────────────────────────────────────");

  for (const [kind, list] of [...byKind.entries()].sort((a, b) => b[1].length - a[1].length)) {
    console.log(`\n  ${kind.toUpperCase()}  (${list.length})`);
    const show = SHOW_ALL ? list : list.slice(0, 12);
    for (const f of show) {
      console.log(`     ${f.parser}  (logParsers.ts:${f.line})`);
      console.log(`        ${f.detail}`);
    }
    if (!SHOW_ALL && list.length > show.length) {
      console.log(`     … ${list.length - show.length} more (--all)`);
    }
  }

  console.log("\n───────────────────────────────────────────────────────────────");
  console.log("  A finding is a CANDIDATE, not proof. Some vendors really do");
  console.log("  prefix identifiers — check the token against that product's");
  console.log("  documented format before changing a gate. The value here is");
  console.log("  that the question gets asked at all: a synthetic fixture built");
  console.log("  FROM a gate can never disprove the gate, so no amount of green");
  console.log("  corpus tests will surface these.");
}

// ── Check 2: gates that cannot all be satisfied at once ─────────────────────
//
// Check 1 looks for INVENTED PREFIXES — a gate demanding `nxos_version=` when
// no device emits such a field. It cannot see a different shape, which is how
// parseNginxIngress came to be dead code that looked alive:
//
//   · a gate requires a vendor MARKER, which on a forwarded line lives in the
//     syslog program tag
//   · and an anchored `line.match(/^…/)` is then a HARD gate — `if (!m) return
//     null` — so that same prefix pushes the payload off the start and the
//     anchor fails
//
// Neither transport form can satisfy both: a bare line has no marker, a
// forwarded one has no payload at position 0. Every ingress access log fell
// through to generic BSD syslog for exactly this reason.
//
// A soft anchor is fine and common — most parsers fall back to another
// timestamp source — so only a HARD one counts. Of 3,867 parser functions this
// found 9 candidates and exactly 1 hard gate, which is the honest scale: the
// shape is rare, and it is worth asking about precisely because a corpus
// fixture built FROM a gate can never expose it.
function auditMutuallyExclusiveGates(lines: string[]): Finding[] {
  const out: Finding[] = [];
  const fns: { name: string; start: number; end: number }[] = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^function (parse\w+)\s*\(/);
    if (!m) continue;
    if (fns.length) fns[fns.length - 1].end = i - 1;
    fns.push({ name: m[1], start: i, end: lines.length - 1 });
  }
  for (const fn of fns) {
    const body = lines.slice(fn.start, Math.min(fn.end, fn.start + 60));
    const gate = body.find((l) => /if \(!\/.*\/i?\.test\(line\)\) return null;/.test(l));
    const ai = body.findIndex((l) => /line\.match\(\/\^/.test(l));
    if (!gate || ai < 0) continue;
    const varName = (body[ai].match(/const (\w+)\s*=/) ?? [])[1];
    if (!varName) continue;
    // Only a HARD anchor is a reachability hazard.
    const after = body.slice(ai + 1, ai + 6).join(" ");
    if (!new RegExp(`if \\s*\\(\\s*!${varName}\\s*\\)\\s*return null`).test(after)) continue;
    out.push({
      parser: fn.name,
      line: fn.start + 1,
      kind: "mutually-exclusive",
      detail:
        `gates on a vendor marker AND hard-fails an anchored match against the RAW line ` +
        `— a syslog-forwarded line satisfies the marker (it is in the program tag) but ` +
        `breaks the anchor. Match against _extSyslogBody(line) if this format is ever forwarded.`,
    });
  }
  return out;
}

main();
