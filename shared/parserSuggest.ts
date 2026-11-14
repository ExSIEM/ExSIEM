/**
 * A first draft of a custom parser, worked out from sample lines — no AI model.
 *
 * The parser builder asked its author to start from a blank detection regex and
 * a JSON array of extraction rules. Most logs an analyst needs a parser for are
 * one of three shapes, and each can be read off the samples: key=value pairs, a
 * JSON object per line, or free text with addresses in it. This proposes the
 * "which lines" match and one extraction rule per field it can see, mapped to the
 * standard column where the key is a familiar name, so the author starts from
 * something that already works on their samples and edits from there.
 *
 * Pure and deterministic (shared by the page and its test). Every regex it
 * returns is linear: single bounded character classes, no nested quantifiers.
 */

export interface SuggestedFieldRule { field: string; regex: string; group: number }
export interface ParserSuggestion {
  format: "key=value" | "json" | "text" | "none";
  detectContains: string;
  detectRegex: string;
  fieldRules: SuggestedFieldRule[];
  /** Plain sentences for the author: what was recognised and what still needs a hand. */
  notes: string[];
}

/** The engine's own columns (server/customParserEngine.ts); anything else is kept as a custom field. */
export const PARSER_STANDARD_FIELDS = [
  "message", "level", "category", "source", "sourceIp", "destinationIp", "port", "protocol", "action", "user", "hostname", "application",
] as const;

const ALIASES: Record<string, string> = {
  src: "sourceIp", srcip: "sourceIp", src_ip: "sourceIp", source_ip: "sourceIp", sourceip: "sourceIp", sip: "sourceIp", client_ip: "sourceIp", clientip: "sourceIp", remote_addr: "sourceIp", remote_ip: "sourceIp", ip: "sourceIp", c_ip: "sourceIp",
  dst: "destinationIp", dstip: "destinationIp", dst_ip: "destinationIp", dest_ip: "destinationIp", destination_ip: "destinationIp", destinationip: "destinationIp", dip: "destinationIp", server_ip: "destinationIp", s_ip: "destinationIp",
  user: "user", username: "user", user_name: "user", usr: "user", account: "user", login: "user", suser: "user", duser: "user", principal: "user",
  action: "action", act: "action", result: "action", outcome: "action", status: "action", disposition: "action", verdict: "action",
  msg: "message", message: "message", description: "message", desc: "message",
  dport: "port", dst_port: "port", dstport: "port", dest_port: "port", destination_port: "port", port: "port", dpt: "port",
  proto: "protocol", protocol: "protocol",
  host: "hostname", hostname: "hostname", dvc: "hostname", device: "hostname", devname: "hostname", computer: "hostname",
  app: "application", application: "application", service: "application", program: "application",
  level: "level", severity: "level", sev: "level", loglevel: "level",
};

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const IPV4 = "(?:\\d{1,3}\\.){3}\\d{1,3}";
const STOP = new Set(["info", "warn", "warning", "error", "debug", "notice", "true", "false", "null", "none",
  "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec", "mon", "tue", "wed", "thu", "fri", "sat", "sun"]);

function fieldFor(key: string, taken: Set<string>): string {
  const std = ALIASES[key.toLowerCase()];
  if (std && !taken.has(std)) return std;
  // A custom field keeps the sender's own name, made safe to use as a field name.
  let name = key.replace(/[^A-Za-z0-9_]/g, "_").replace(/^_+|_+$/g, "") || "field";
  if ((PARSER_STANDARD_FIELDS as readonly string[]).includes(name)) name = `${name}_2`;
  let n = name, i = 2;
  while (taken.has(n)) n = `${name}_${i++}`;
  return n;
}

/** A literal every sample contains and that looks like a name for the product, or "". */
function commonLiteral(lines: string[], exclude: Set<string>): string {
  const first = lines[0].match(/[A-Za-z][A-Za-z0-9_-]{3,40}(?![\w-]*=)/g) ?? [];
  let best = "";
  for (const tok of first) {
    const low = tok.toLowerCase();
    if (STOP.has(low) || exclude.has(low) || /^\d+$/.test(tok)) continue;
    if (!lines.every((l) => l.includes(tok))) continue;
    // Prefer an ALL-CAPS product-style tag, then the longest.
    const score = (/^[A-Z0-9_-]+$/.test(tok) ? 100 : 0) + tok.length;
    const bestScore = best ? (/^[A-Z0-9_-]+$/.test(best) ? 100 : 0) + best.length : -1;
    if (score > bestScore) best = tok;
  }
  return best;
}

export function suggestParserFromSamples(sampleLines: readonly string[]): ParserSuggestion {
  const lines = sampleLines.map((l) => String(l).trim()).filter(Boolean).slice(0, 20).map((l) => l.slice(0, 4000));
  const none: ParserSuggestion = { format: "none", detectContains: "", detectRegex: "", fieldRules: [], notes: ["Paste a few sample lines first."] };
  if (lines.length === 0) return none;
  const need = Math.max(1, Math.ceil(lines.length / 2));
  const taken = new Set<string>();
  const rules: SuggestedFieldRule[] = [];
  const notes: string[] = [];
  const add = (key: string, regex: string) => {
    let re: RegExp;
    try { re = new RegExp(regex); } catch { return; }
    if (!lines.some((l) => { const m = re.exec(l); return !!m && m[1] !== undefined && m[1] !== ""; })) return;
    const field = fieldFor(key, taken);
    taken.add(field);
    rules.push({ field, regex, group: 1 });
  };

  // ── JSON object per line ────────────────────────────────────────────────
  const objs = lines.map((l) => { if (l[0] !== "{") return null; try { const o = JSON.parse(l); return o && typeof o === "object" && !Array.isArray(o) ? o as Record<string, unknown> : null; } catch { return null; } });
  if (objs.every(Boolean)) {
    const count = new Map<string, number>();
    for (const o of objs) for (const [k, v] of Object.entries(o!)) if (v !== null && typeof v !== "object") count.set(k, (count.get(k) ?? 0) + 1);
    const keys = [...count.entries()].filter(([k, n]) => n >= need && k.length <= 40 && /^[\w.@-]+$/.test(k)).map(([k]) => k).slice(0, 24);
    for (const k of keys) add(k, `"${esc(k)}"\\s*:\\s*"?([^",}\\]]{1,400})`);
    const inAll = [...count.entries()].filter(([, n]) => n === lines.length).map(([k]) => k).sort((a, b) => b.length - a.length)[0] ?? keys[0] ?? "";
    notes.push(`Read as JSON, one object per line: ${rules.length} top-level field${rules.length === 1 ? "" : "s"}. Nested objects are not extracted — add a rule for any you need.`);
    return { format: "json", detectContains: inAll ? `"${inAll}"` : "{", detectRegex: inAll ? `"${esc(inAll)}"\\s*:` : "^\\{", fieldRules: rules, notes };
  }

  // ── key=value ───────────────────────────────────────────────────────────
  const kvRe = /(?:^|[\s,;|\[(])([A-Za-z_][\w.-]{0,40})=("[^"]*"|'[^']*'|[^\s,;|\])]*)/g;
  const seen = new Map<string, { lines: number; quoted: number; spaced: number }>();
  const order: string[] = [];
  for (const l of lines) {
    const inLine = new Set<string>();
    for (const m of l.matchAll(kvRe)) {
      const k = m[1], v = m[2];
      if (inLine.has(k)) continue;
      inLine.add(k);
      if (!seen.has(k)) { seen.set(k, { lines: 0, quoted: 0, spaced: 0 }); order.push(k); }
      const s = seen.get(k)!;
      s.lines++;
      if (v[0] === '"') { s.quoted++; if (/\s/.test(v)) s.spaced++; }
    }
  }
  const kvKeys = order.filter((k) => seen.get(k)!.lines >= need).slice(0, 30);
  if (kvKeys.length >= 2) {
    for (const k of kvKeys) {
      const s = seen.get(k)!;
      add(k, s.quoted === s.lines || s.spaced > 0 ? `\\b${esc(k)}="([^"]*)"` : s.quoted === 0 ? `\\b${esc(k)}=([^\\s,;|"]+)` : `\\b${esc(k)}="?([^"\\s,;|]+)`);
    }
    const tag = commonLiteral(lines, new Set(kvKeys.map((k) => k.toLowerCase())));
    const inAll = kvKeys.filter((k) => seen.get(k)!.lines === lines.length);
    const detectContains = tag || (inAll[0] ? `${inAll[0]}=` : `${kvKeys[0]}=`);
    const detectRegex = tag ? `\\b${esc(tag)}\\b` : `\\b${esc(detectContains)}`;
    notes.push(`Read as key=value: ${rules.length} field${rules.length === 1 ? "" : "s"}; ${rules.filter((r) => (PARSER_STANDARD_FIELDS as readonly string[]).includes(r.field)).length} mapped to standard columns, the rest kept under their own names.`);
    if (!tag) notes.push(`No product tag is common to every line, so lines are matched on "${detectContains}" — tighten it if other sources send that key too.`);
    return { format: "key=value", detectContains, detectRegex, fieldRules: rules, notes };
  }

  // ── free text ───────────────────────────────────────────────────────────
  add("src", `(${IPV4})`);
  if (lines.filter((l) => (l.match(new RegExp(IPV4, "g")) ?? []).length >= 2).length >= need) add("dst", `${IPV4}[^\\n]{0,200}?(${IPV4})`);
  add("user", `\\buser(?:name)?[=: ]+"?([\\w.@\\\\-]{1,128})`);
  const tag = commonLiteral(lines, new Set());
  notes.push(rules.length
    ? `Free text: found ${rules.map((r) => r.field).join(", ")}. Add a rule for anything else you want as a field.`
    : "Free text with no recognisable fields — add extraction rules for what you need.");
  if (!tag) notes.push("No word is common to every sample; say which lines this parser is for.");
  return { format: "text", detectContains: tag, detectRegex: tag ? `\\b${esc(tag)}\\b` : "", fieldRules: rules, notes };
}
