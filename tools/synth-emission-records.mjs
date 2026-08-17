// Derive a candidate record for each parser from the fields it READS in its
// EMISSION, not from its entry gate.
//
// Gate-derived synthesis is what produced the four bad fixtures replaced this
// session: it supplies the minimum to pass the guard, which encodes the guard's
// bug as a contract and fails the moment the guard is fixed. Emission-derived
// synthesis supplies what the parser expects to FIND, so it exercises the real
// field extraction, and the check is "does it route to itself".
import { readFileSync, writeFileSync, readdirSync } from "fs";
const src = ["server/logParsers.ts", ...readdirSync("server/parsers").filter(f => f.endsWith(".ts")).sort().map(f => "server/parsers/" + f)]
  .map(f => readFileSync(f, "utf8")).join("\n"); // barrel + mechanically-split packs
const lines = src.split("\n");

const starts = [];
lines.forEach((l, i) => { const m = /^(?:export )?function (parse\w+)\(/.exec(l); if (m) starts.push([i, m[1]]); });

// Plausible value for a key, by name.
const val = (k) => {
  const s = k.toLowerCase();
  if (/(^|_)(ip|addr|address)$|ipaddress|srcip|dstip|clientip|remote_addr/.test(s)) return "203.0.113.9";
  if (/port$/.test(s)) return 443;
  if (/(time|date|ts)$|timestamp|_at$/.test(s)) return "2026-08-03T10:00:00Z";
  if (/count$|^num|total|bytes$|score$|^id$|id$/.test(s)) return /id$/.test(s) ? "id-9001" : 42;
  if (/severity|level|priority/.test(s)) return "high";
  if (/user|actor|principal|account|owner|login|email/.test(s)) return "mallory@corp.com";
  if (/host|device|machine|computer|node|asset|endpoint/.test(s)) return "FIN-WS-014";
  if (/file|path|object|resource|artifact|image|repo/.test(s)) return "/prod/customers.csv";
  if (/url|uri|domain|fqdn|site/.test(s)) return "https://evil.test/a";
  if (/hash|sha256|checksum/.test(s)) return "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
  if (/action|verdict|disposition|status|result|outcome|state/.test(s)) return "blocked";
  if (/proto/.test(s)) return "tcp";
  if (/bool|is_|has_|enabled|verified/.test(s)) return true;
  return "v-" + k;
};

const out = [];
for (let i = 0; i < starts.length; i++) {
  const [ln, name] = starts[i];
  const end = i + 1 < starts.length ? starts[i + 1][0] : lines.length;
  const body = lines.slice(ln, end).join("\n");
  if (!body.includes("_parseJsonMemo") && !body.includes("JSON.parse") && !/\(obj: any\)/.test(lines[ln])) continue;
  // Keys the parser reads anywhere (gate AND emission), top-level only.
  const keys = new Set();
  for (const m of body.matchAll(/obj\??\.(\w+)|obj\??\["([^"]+)"\]/g)) {
    const k = m[1] ?? m[2];
    if (k && k.length > 1 && !/^(?:then|now|map|find|filter|slice|split|toString|length|includes|test)$/.test(k)) keys.add(k);
  }
  // Literals the gate compares against, so `product === "X"` style gates pass.
  const eq = {};
  for (const m of body.matchAll(/obj\??\.(\w+)\s*!==\s*['"]([^'"]+)['"]/g)) eq[m[1]] = m[2];
  if (keys.size < 2) continue;
  const rec = {};
  for (const k of [...keys].slice(0, 24)) rec[k] = eq[k] ?? val(k);
  Object.assign(rec, eq);
  out.push({ parser: name, line: JSON.stringify(rec) });
}
writeFileSync(process.argv[2], JSON.stringify(out, null, 1));
console.log(`synthesised ${out.length} emission-derived candidates`);
