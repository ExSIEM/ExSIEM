/**
 * Log Search's ExQL box used to be a blank text field: an analyst who typed
 * `sourceip 8.8.8.8` (the natural, Splunk/QRadar-muscle-memory way to write
 * it) got zero results and no hint that the missing colon was the problem.
 * "Old-school search, made easier via the GUI" — the user's own framing —
 * meant the box itself should recognize a known field and offer the fix,
 * with no AI involved and no risk of teaching syntax the engine rejects.
 *
 * FIX: client/src/lib/searchSuggestions.ts computes suggestions from
 * client/src/lib/generated/exqlSuggestionCatalog.ts, which
 * tools/extract-exql-suggestion-catalog.ts generates by READING
 * server/exqlEngine.ts's EXQL_SHORTCUT_SPECS and KV_ALLOWED_FIELDS — the
 * exact two declarations that decide whether the engine will treat a word
 * as a field. A suggestion is, by construction, never one the parser would
 * then refuse.
 *
 * HOW THIS IS CHECKED. Section 1 re-extracts the catalog from the live
 * server source and diffs it against the committed generated file — this is
 * the part that can drift and IS the gate (red-proof: rename a field in the
 * live extraction output and confirm it goes red). Section 2 drives the
 * suggestion engine's pure functions, including the user's own literal
 * example. Section 3 pins the client wiring.
 *
 * Run: npx tsx tests/log-search-suggestions.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { extractExqlSuggestionCatalog, renderCatalogModule, CATALOG_PATH } from "../tools/extract-exql-suggestion-catalog";
import {
  getSearchSuggestions,
  applySearchSuggestion,
  fieldCompletions,
  isKnownFieldAlias,
  type SearchSuggestion,
} from "../client/src/lib/searchSuggestions";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

function top(text: string, cursor?: number): SearchSuggestion | undefined {
  return getSearchSuggestions(text, cursor ?? text.length)[0];
}

console.log("\n=== 1. the generated catalog matches server/exqlEngine.ts right now ===");
{
  const catalog = extractExqlSuggestionCatalog();
  ok(catalog.shortcuts.length > 40, `extraction found a plausible number of shortcuts  [${catalog.shortcuts.length}]`);
  ok(catalog.kvFields.length > 20, `extraction found a plausible number of kv fields  [${catalog.kvFields.length}]`);
  ok(catalog.shortcuts.some((s) => s.id === "src" && s.names.includes("sourceIp") && s.names.includes("src")),
    "the 'src' shortcut's names include both 'sourceIp' and 'src'");
  ok(catalog.kvFields.map((f) => f.toLowerCase()).includes("sourceip"),
    "KV_ALLOWED_FIELDS includes 'sourceip'");

  const rendered = renderCatalogModule(catalog);
  const committed = readFileSync(CATALOG_PATH, "utf8");
  ok(rendered === committed,
    "client/src/lib/generated/exqlSuggestionCatalog.ts is exactly what extracting server/exqlEngine.ts produces right now — regenerate with `npx tsx tools/extract-exql-suggestion-catalog.ts --write` if this fails");
}

console.log("\n=== 2. the suggestion engine (pure functions) ===");
{
  ok(isKnownFieldAlias("sourceip"), "isKnownFieldAlias('sourceip') is true");
  ok(isKnownFieldAlias("SourceIP"), "isKnownFieldAlias is case-insensitive");
  ok(!isKnownFieldAlias("bogusfield"), "isKnownFieldAlias('bogusfield') is false");

  const completions = fieldCompletions("sourc");
  ok(completions.includes("sourceip"), `fieldCompletions('sourc') includes 'sourceip'  [${completions.join(",")}]`);
  ok(completions.includes("source"), `fieldCompletions('sourc') includes 'source'  [${completions.join(",")}]`);
  ok(fieldCompletions("zzzznotafield").length === 0, "fieldCompletions returns nothing for a prefix matching no alias");
  ok(fieldCompletions("").length === 0, "fieldCompletions returns nothing for an empty prefix");

  console.log("\n  --- the user's own literal example ---");
  {
    const text = "sourceip 8.8.8.8";
    const s = top(text);
    ok(s?.kind === "colon-fix", `getSearchSuggestions('${text}')'s top suggestion is a colon-fix  [${s?.kind}]`);
    const applied = s ? applySearchSuggestion(text, s) : null;
    ok(applied?.text === "sourceip:8.8.8.8", `applying it turns "${text}" into "sourceip:8.8.8.8"  [${applied?.text}]`);
    ok(applied?.cursorPos === applied?.text.length, "the cursor lands at the end of the fixed query");
  }

  console.log("\n  --- case and position ---");
  {
    const applied = applySearchSuggestion("SourceIP 8.8.8.8", top("SourceIP 8.8.8.8")!);
    ok(applied.text === "SourceIP:8.8.8.8", `the field's original casing is preserved  [${applied.text}]`);
  }
  {
    // The fix must isolate the TRAILING field/value pair, not swallow an
    // earlier already-valid clause.
    const text = "level:error sourceip 8.8.8.8";
    const applied = applySearchSuggestion(text, top(text)!);
    ok(applied.text === "level:error sourceip:8.8.8.8", `only the trailing pair is fixed  [${applied.text}]`);
  }
  {
    // Already has a colon — nothing to fix.
    const s = top("sourceip:8.8.8.8");
    ok(s === undefined, "an already-colon'd field:value produces no suggestion");
  }
  {
    // Unknown word — never invents a field the engine doesn't have.
    const s = top("randomfield 123");
    ok(s === undefined, "an unrecognized word next to a value produces no colon-fix suggestion");
  }
  {
    // Mid-word field-name completion (cursor inside the token being typed).
    const text = "sourc";
    const s = getSearchSuggestions(text, text.length);
    ok(s.every((x) => x.kind === "field-completion"), "typing a partial field name yields only field-completion suggestions");
    ok(s.some((x) => x.insertText === "sourceip:"), `one completion inserts 'sourceip:'  [${s.map((x) => x.insertText).join(",")}]`);
    const applied = applySearchSuggestion(text, s.find((x) => x.insertText === "sourceip:")!);
    ok(applied.text === "sourceip:" && applied.cursorPos === applied.text.length,
      `accepting it produces 'sourceip:' with the cursor after the colon  [${applied.text}]`);
  }
  {
    // A shortcut alias that maps through EXQL_SHORTCUT_SPECS (not KV_ALLOWED_FIELDS) still fires.
    const applied = applySearchSuggestion("mitre T1059", top("mitre T1059")!);
    ok(applied.text === "mitre:T1059", `a shortcut-only alias ('mitre') still gets the colon fix  [${applied.text}]`);
  }
}

console.log("\n=== 3. client wiring (client/src/pages/log-search.tsx) ===");
{
  const page = stripComments(read("client/src/pages/log-search.tsx"));
  ok(/import \{ getSearchSuggestions, applySearchSuggestion, type SearchSuggestion \} from "@\/lib\/searchSuggestions";/.test(page),
    "log-search.tsx imports the suggestion engine");
  ok(/const \[exqlSuggestions, setExqlSuggestions\] = useState<SearchSuggestion\[\]>\(\[\]\);/.test(page),
    "…and holds the current suggestion list in state");
  ok(/onChange=\{\(e\) => \{\s*const value = e\.target\.value;\s*setExqlText\(value\);\s*updateExqlSuggestions\(value, e\.target\.selectionStart \?\? value\.length\);/.test(page),
    "the ExQL textarea recomputes suggestions on every change, at the live cursor position");
  ok(/if \(e\.key === "Tab"\) \{\s*e\.preventDefault\(\);\s*applyExqlSuggestion\(exqlSuggestions\[exqlSuggestionIndex\]\);/.test(page),
    "Tab accepts the active suggestion instead of moving focus");
  ok(/data-testid="exql-suggestions"/.test(page), "the suggestion list renders with a stable test id");
  ok(/onMouseDown=\{\(e\) => \{ e\.preventDefault\(\); applyExqlSuggestion\(s\); \}\}/.test(page),
    "clicking a suggestion applies it (mousedown, so the textarea never loses focus first)");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
