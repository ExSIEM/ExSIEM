/**
 * Ground truth for Log Search's type-ahead suggestions, read from the ExQL
 * engine itself rather than hand-copied.
 *
 * WHY THIS EXISTS. The suggestion box in client/src/pages/log-search.tsx
 * (via client/src/lib/searchSuggestions.ts) needs to know which words the
 * engine will actually treat as a field — "sourceip:" is a real shortcut,
 * "srcaddr:" is not — or it teaches analysts syntax the parser doesn't
 * accept. server/exqlEngine.ts cannot be imported into the client bundle (it
 * pulls in `pg`, Drizzle, the ClickHouse client and the rest of the server),
 * so this reads the two declarations that define "a recognized field" as
 * TEXT and extracts them:
 *
 *   - EXQL_SHORTCUT_SPECS  (colon shortcuts: `sourceIp:`, `mitre:`, `host:`…)
 *   - KV_ALLOWED_FIELDS    (the base-segment `field=value` allowlist)
 *
 * and writes what it finds to client/src/lib/generated/exqlSuggestionCatalog.ts
 * — plain data, no server imports, safe for the browser bundle.
 *
 *   npx tsx tools/extract-exql-suggestion-catalog.ts            # print it
 *   npx tsx tools/extract-exql-suggestion-catalog.ts --write    # record it
 *
 * Regenerate ONLY with --write, and read the diff: a new shortcut alias shows
 * up as one added line; the engine growing elsewhere produces no diff at all.
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const ENGINE_PATH = join(ROOT, "server", "exqlEngine.ts");
export const CATALOG_PATH = join(ROOT, "client", "src", "lib", "generated", "exqlSuggestionCatalog.ts");

export interface ExqlShortcutEntry {
  id: string;
  names: string[];
}

export interface ExqlSuggestionCatalog {
  shortcuts: ExqlShortcutEntry[];
  kvFields: string[];
}

/** Slice the text strictly between a start marker and the next line that is (only, at any indent) `]);`. */
function sliceBlock(source: string, startMarker: string, label: string): string {
  const start = source.indexOf(startMarker);
  if (start === -1) throw new Error(`extract-exql-suggestion-catalog: could not find ${label} start marker in server/exqlEngine.ts — has it been renamed?`);
  const bodyStart = start + startMarker.length;
  const closeRe = /\n[ \t]*\]\);/;
  const relEnd = source.slice(bodyStart).search(closeRe);
  if (relEnd === -1) throw new Error(`extract-exql-suggestion-catalog: could not find ${label}'s closing "]);" in server/exqlEngine.ts`);
  return source.slice(bodyStart, bodyStart + relEnd);
}

function parseShortcutSpecs(source: string): ExqlShortcutEntry[] {
  const block = sliceBlock(source, "export const EXQL_SHORTCUT_SPECS: readonly ExqlShortcutSpec[] = Object.freeze([", "EXQL_SHORTCUT_SPECS");
  const entries: ExqlShortcutEntry[] = [];
  // Every declared spec is one line: { id: "x", names: ["a", "b"], ... }
  const lineRe = /\{\s*id:\s*"([^"]+)"\s*,\s*names:\s*\[([^\]]*)\]/g;
  let m: RegExpExecArray | null;
  while ((m = lineRe.exec(block)) !== null) {
    const id = m[1];
    const names = [...m[2].matchAll(/"([^"]+)"/g)].map((mm) => mm[1]);
    if (names.length === 0) throw new Error(`extract-exql-suggestion-catalog: shortcut "${id}" parsed with zero names — extraction regex is out of sync with the source format`);
    entries.push({ id, names });
  }
  if (entries.length === 0) throw new Error("extract-exql-suggestion-catalog: parsed zero EXQL_SHORTCUT_SPECS entries — the block format changed and this extractor needs updating");
  return entries;
}

function parseKvAllowedFields(source: string): string[] {
  const block = sliceBlock(source, "const KV_ALLOWED_FIELDS = new Set([", "KV_ALLOWED_FIELDS");
  const fields = [...block.matchAll(/"([^"]+)"/g)].map((mm) => mm[1]);
  if (fields.length === 0) throw new Error("extract-exql-suggestion-catalog: parsed zero KV_ALLOWED_FIELDS entries — the block format changed and this extractor needs updating");
  return fields;
}

export function extractExqlSuggestionCatalog(): ExqlSuggestionCatalog {
  const source = readFileSync(ENGINE_PATH, "utf8");
  return {
    shortcuts: parseShortcutSpecs(source),
    kvFields: parseKvAllowedFields(source),
  };
}

export function renderCatalogModule(catalog: ExqlSuggestionCatalog): string {
  const lines: string[] = [];
  lines.push("/**");
  lines.push(" * GENERATED FILE — do not hand-edit.");
  lines.push(" *");
  lines.push(" * Regenerate with `npx tsx tools/extract-exql-suggestion-catalog.ts --write`");
  lines.push(" * after server/exqlEngine.ts's EXQL_SHORTCUT_SPECS or KV_ALLOWED_FIELDS");
  lines.push(" * changes. tests/exql-suggestion-catalog-matches-source.test.ts fails the");
  lines.push(" * build if this file drifts from the engine it mirrors.");
  lines.push(" */");
  lines.push("export interface ExqlShortcutEntry {");
  lines.push("  id: string;");
  lines.push("  names: string[];");
  lines.push("}");
  lines.push("");
  lines.push("export const EXQL_SUGGESTION_SHORTCUTS: readonly ExqlShortcutEntry[] = [");
  for (const s of catalog.shortcuts) {
    lines.push(`  { id: ${JSON.stringify(s.id)}, names: [${s.names.map((n) => JSON.stringify(n)).join(", ")}] },`);
  }
  lines.push("];");
  lines.push("");
  lines.push("export const EXQL_SUGGESTION_KV_FIELDS: readonly string[] = [");
  lines.push(`  ${catalog.kvFields.map((f) => JSON.stringify(f)).join(", ")},`);
  lines.push("];");
  lines.push("");
  return lines.join("\n");
}

if (process.argv[1] && process.argv[1].endsWith("extract-exql-suggestion-catalog.ts")) {
  const catalog = extractExqlSuggestionCatalog();
  const rendered = renderCatalogModule(catalog);
  if (process.argv.includes("--write")) {
    writeFileSync(CATALOG_PATH, rendered);
    console.log(`✅ wrote ${CATALOG_PATH}: ${catalog.shortcuts.length} shortcuts, ${catalog.kvFields.length} kv fields`);
  } else {
    console.log(rendered);
    console.error(`\n${catalog.shortcuts.length} shortcuts, ${catalog.kvFields.length} kv fields`);
  }
  process.exit(0);
}
