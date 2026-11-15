/** ExSIEM — release regression test. */
/**
 * A JSON document is only offered to the vendor parsers that could claim it.
 *
 * WHERE THIS CAME FROM. A JSON line no vendor recognises — an application's own
 * structured log, which is most of what a new source sends — was offered to
 * every one of ~1,160 vendor parsers in turn, each returning null after reading
 * a key the document did not have. Worse, the chain was one 3,500-line function,
 * too large for the engine to compile, so it ran interpreted. Measured on the
 * production bundle form: 54 µs per such line, before any field was extracted.
 *
 * WHAT CHANGED. Each parser's opening guard already says which keys it cannot
 * do without (`if (!obj?.headline || !obj?.account_name) return null`).
 * tools/json-key-gates.ts reads that from the parser's own source and writes it
 * at the call site as a test against the document's key set; the chain is cut
 * into parts small enough to compile; and a part made only of gated sites is
 * not entered at all unless the document carries a key one of its gates names.
 * Same line: 13 µs.
 *
 * WHAT THIS HOLDS.
 *   1. The gates in the dispatcher, and the part table, are exactly what the
 *      tool derives from the parsers today — so a gate cannot outlive its guard,
 *      and a new site cannot be added without one.
 *   2. The derivation refuses the cases where a key is NOT necessary: a regular
 *      expression over the value, `== null`, a name every object answers to,
 *      a parser that hands the document elsewhere first.
 *   3. Against every JSON record in the parser corpus, and each of them with
 *      each top-level key removed in turn: a parser whose gate is closed returns
 *      null when called anyway, and the whole dispatcher gives the same answer
 *      with gating on and off.
 *   4. No dispatched parser writes to the top level of its document (the key
 *      set is read once).
 *   5. A document nobody recognises enters fewer than half the parts, and none
 *      of the skippable ones when no parser names any of its keys.
 *
 * Shown to fail: delete one gate from a site (1); or make a gate name a key its
 * parser does not require (1 and 3).
 *
 * Run: npx tsx tests/json-dispatch-is-key-gated.test.ts
 */
import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import {
  DISPATCH, KEYS_FILE, deriveRequirement, documentName, gateExpression, loadParserFunctions, mutatesParam, readParts, readSites, regenerate,
} from "../tools/lib/json-key-requirements";
import { parseJSON, _setJsonKeyGateForTest, _partsEnteredForTest } from "../server/parsers/jsonDispatch";

let passed = 0, failed = 0;
const ok = (cond: unknown, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};
const ROOT = path.resolve(import.meta.dirname, "..");

// ── 1. the file carries what the tool derives ────────────────────────────────
console.log("\n── the gates are the ones the parsers' guards imply ──");
const r = regenerate(ROOT);
ok(r.text === r.current, `${DISPATCH} matches (else: npx tsx tools/json-key-gates.ts --write)`);
ok(r.keysText === r.keysCurrent, `${KEYS_FILE} matches`);
ok(r.sites > 1100 && r.gated / r.sites >= 0.9, `${r.gated} of ${r.sites} parser sites are gated by key`);
const parts = readParts(r.current);
const pure = parts.filter((p) => p.pure);
ok(parts.length > 40 && parts.every((p) => p.statements <= 61), `the chain is in ${parts.length} parts, none over 60 statements — small enough to compile`);
ok(pure.length >= 45, `${pure.length} of them are entered only for a document carrying one of their keys`);
{
  // Every tool-owned site sits inside a part — none left in the body of parseJSON itself.
  const sf = ts.createSourceFile("d.ts", r.current, ts.ScriptTarget.ES2022, true);
  const inParts = new Set<number>();
  const visit = (n: ts.Node) => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && /^_part\d+$/.test(n.name.text)) {
      const a = sf.getLineAndCharacterOfPosition(n.getStart()).line + 1, b = sf.getLineAndCharacterOfPosition(n.getEnd()).line + 1;
      for (let l = a; l <= b; l++) inParts.add(l);
      return;
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  const outside = readSites(r.current).filter((s) => !inParts.has(s.lineNo));
  ok(outside.length === 0, `every site is inside a part${outside.length ? `  [line ${outside[0].lineNo}: ${outside[0].parser}]` : ""}`);
}

// ── 2. the derivation only answers when it is certain ────────────────────────
console.log("\n── what a guard does and does not prove ──");
function derive(body: string, param = "obj"): string | null {
  const sf = ts.createSourceFile("t.ts", `function p(${param}: any): any { ${body} }`, ts.ScriptTarget.ES2022, true);
  const d = deriveRequirement(sf.statements[0] as ts.FunctionDeclaration);
  return gateExpression(d.req, d.kind === "line" ? "L" : "K");
}
const cases: Array<[string, string, string | null]> = [
  ["a missing key", `if (!obj.a) return null; return {};`, `K.has("a")`],
  ["either of two", `if (!obj.a && !obj?.b?.c) return null; return {};`, `(K.has("a")||K.has("b"))`],
  ["both of two", `if (!obj.a || !obj.b) return null; return {};`, `K.has("a")&&K.has("b")`],
  ["a typed key", `if (typeof obj.a !== "string" || !obj.a.startsWith("x")) return null; return {};`, `K.has("a")`],
  ["an exact value", `if (obj.kind !== "audit") return null; return {};`, `K.has("kind")`],
  ["through a const", `const u = obj.user?.name ?? obj.username ?? ""; if (!u) return null; return {};`, `(K.has("user")||K.has("username"))`],
  ["=== undefined", `if (obj.sid === undefined) return null; return {};`, `K.has("sid")`],
  ["a line-taking parser", `try { const o = _parseJsonMemo(line); if (!o.menlo && o.vendor !== "menlo") return null; return {}; } catch { return null; }`, `(L.has("menlo")||L.has("vendor"))`],
  // — and the ones that prove nothing —
  ["a regular expression over the value", `if (!/x/.test(obj.a)) return null; return {};`, null],
  ["a regular expression over String(value)", `if (!/undefined|x/.test(String(obj.a))) return null; return {};`, null],
  ["== null (true for a missing key)", `if (obj.a == null) return {}; return null;`, null],
  ["!== null (true for a missing key)", `if (!(obj.a !== null)) return null; return {};`, null],
  ["a name every object answers to", `if (!obj.constructor || !obj.toString) return null; return {};`, null],
  ["a default that is truthy", `const a = obj.a || "x"; if (!a) return null; return {};`, null],
  ["the document handed elsewhere first", `const o = unwrap(obj); if (!obj.a) return null; return {};`, null],
  ["the parameter reassigned", `obj = obj.data || obj; if (!obj.a) return null; return {};`, null],
  ["a top-level key written", `obj.a = obj.a || obj.b; if (!obj.a) return null; return {};`, null],
  ["a guard after an early success", `if (obj.fast) return {}; if (!obj.a) return null; return {};`, null],
  ["a guard that returns something else", `if (!obj.a) return fallback(obj); return {};`, null],
  ["a line parser whose catch salvages", `try { const o = _parseJsonMemo(line); if (!o.a) return null; return {}; } catch { return {}; }`, null],
];
for (const [what, body, want] of cases) {
  const got = derive(body, body.includes("_parseJsonMemo(line)") ? "line" : "obj");
  ok(got === want, `${what}: ${want ?? "no gate"}${got === want ? "" : `  [got ${got}]`}`);
}

// ── corpus ───────────────────────────────────────────────────────────────────
const corpusDir = path.join(ROOT, "tests/fixtures/parser-corpus");
const docs: Array<{ line: string; obj: Record<string, unknown> }> = [];
for (const f of fs.readdirSync(corpusDir)) {
  if (!f.endsWith(".json")) continue;
  let j: any; try { j = JSON.parse(fs.readFileSync(path.join(corpusDir, f), "utf8")); } catch { continue; }
  for (const c of Array.isArray(j) ? j : (j.cases || j.lines || [])) {
    const l = typeof c === "string" ? c : c?.line;
    if (typeof l !== "string" || !l.trim().startsWith("{")) continue;
    try { const o = JSON.parse(l); if (o && typeof o === "object" && !Array.isArray(o)) docs.push({ line: l, obj: o }); } catch { /* not JSON */ }
  }
}
// Each record as it is, and with each top-level key removed in turn.
const variants: string[] = [];
for (const d of docs) {
  variants.push(d.line);
  for (const k of Object.keys(d.obj)) { const { [k]: _gone, ...rest } = d.obj; variants.push(JSON.stringify(rest)); }
}

// ── 3a. a closed gate means the parser would have said no ────────────────────
console.log("\n── a closed gate never hides a match ──");
const sf = ts.createSourceFile(DISPATCH, r.current, ts.ScriptTarget.ES2022, true);
const impl = new Map<string, (x: any) => unknown>();
for (const st of sf.statements) {
  if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier) || !st.moduleSpecifier.text.startsWith(".")) continue;
  const named = st.importClause?.namedBindings;
  if (!named || !ts.isNamedImports(named)) continue;
  const mod = await import(path.resolve(ROOT, "server/parsers", st.moduleSpecifier.text));
  for (const el of named.elements) { const fn = mod[(el.propertyName ?? el.name).text]; if (typeof fn === "function") impl.set(el.name.text, fn); }
}
type Gate = { parser: string; arg: "obj" | "line"; clauses: string[][]; fn: (x: any) => unknown };
const gates: Gate[] = [];
for (const s of readSites(r.current)) {
  if (!s.gate) continue;
  const fn = impl.get(s.parser);
  if (!fn) continue;
  const clauses = s.gate.split("&&").map((c) => [...c.matchAll(/[KL]\.has\("([^"]*)"\)/g)].map((m) => m[1]));
  gates.push({ parser: s.parser, arg: s.arg, clauses, fn });
}
ok(gates.length > 1000, `${gates.length} gated parsers can be called directly`);
{
  let checked = 0, threw = 0;
  const hidden: string[] = [];
  for (const v of variants) {
    const obj = JSON.parse(v);
    const keys = new Set(Object.keys(obj));
    for (const g of gates) {
      if (g.clauses.every((c) => c.some((k) => keys.has(k)))) continue; // gate open — the parser runs as before
      checked++;
      let out: unknown = null;
      try { out = g.fn(g.arg === "obj" ? obj : v); } catch { threw++; }
      if (out) hidden.push(`${g.parser} claims ${v.slice(0, 90)}`);
    }
  }
  ok(hidden.length === 0, `${checked.toLocaleString("en-US")} closed gates over ${variants.length.toLocaleString("en-US")} documents: the parser behind each returns null${hidden.length ? `  [${hidden.length}: ${hidden[0]}]` : ""}`);
  console.log(`    (${threw} of those calls threw instead — the ungated chain turned a throw into "abandon the rest of the chain"; skipping lets later parsers see the record)`);
}

// ── 3b. the dispatcher answers the same, gated or not ────────────────────────
console.log("\n── same answer with gating on and off ──");
{
  const norm = (x: any) => JSON.stringify(x, (k, v) => (k === "timestamp" ? undefined : v));
  const stamp = (x: any) => (x?.timestamp ? new Date(x.timestamp).getTime() : 0);
  const differ: string[] = [];
  for (const v of variants) {
    _setJsonKeyGateForTest(false); const off = parseJSON(v);
    _setJsonKeyGateForTest(true); const on = parseJSON(v);
    if (norm(on) !== norm(off) || Math.abs(stamp(on) - stamp(off)) > 60_000) differ.push(`${(off as any)?.source} → ${(on as any)?.source}: ${v.slice(0, 100)}`);
  }
  ok(differ.length === 0, `${variants.length.toLocaleString("en-US")} documents give the same record either way${differ.length ? `  [${differ.length}: ${differ.slice(0, 2).join(" | ")}]` : ""}`);
  const claimed = docs.filter((d) => { const o = parseJSON(d.line) as any; return o && o.source !== "json"; }).length;
  ok(claimed > docs.length * 0.8, `and ${claimed} of ${docs.length} corpus records are still claimed by a vendor parser`);
}

// ── 4. the key set is read once, so nobody may change it ─────────────────────
console.log("\n── no parser writes to the top level of its document ──");
{
  const fns = loadParserFunctions(ROOT);
  const called = new Set([...r.current.matchAll(/\b(parse\w+)\((?:obj|line|gdDoc)\b/g)].map((m) => m[1]));
  const writers: string[] = [];
  let n = 0;
  for (const name of called) {
    const fn = fns.get(name); if (!fn) continue;
    const doc = documentName(fn); if (!doc) continue;
    n++;
    const why = mutatesParam(fn, doc);
    if (why) writers.push(`${name} ${why}`);
  }
  ok(n > 1000 && writers.length === 0, `${n} dispatched parsers read their document without writing to it${writers.length ? `  [${writers.slice(0, 3).join("; ")}]` : ""}`);
}

// ── 5. what it buys ──────────────────────────────────────────────────────────
console.log("\n── a document nobody recognises ──");
{
  const app = { app: "billing", requestId: "a1b2", durationMs: 41, customer: "c-99", outcome: "ok", region: "eu", path: "/v1/invoices", worker: 7 };
  const entered = _partsEnteredForTest(JSON.stringify(app));
  const pureIds = new Set(pure.map((p) => p.id));
  ok(entered.length > 0 && entered.length < parts.length / 2, `an application's own log enters ${entered.length} of ${parts.length} parts`);
  const odd = _partsEnteredForTest(JSON.stringify({ zq_alpha: 1, zq_beta: "x", zq_gamma: { a: 1 } }));
  ok(odd.length === parts.length - pure.length && odd.every((id) => !pureIds.has(id)), `one whose keys no parser names enters none of the ${pure.length} skippable parts`);
  const out = parseJSON(JSON.stringify(app)) as any;
  ok(out && out.source === "json", "and is still read by the generic JSON reader");
  const okta = docs.find((d) => /okta/i.test(String((parseJSON(d.line) as any)?.source)));
  ok(!!okta && _partsEnteredForTest(okta.line).some((id) => pureIds.has(id)), "while a vendor's own record opens the part its parser is in");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} json-dispatch-is-key-gated: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
