/** ExSIEM — release regression test. */
/**
 * One direction is one grouping key, and a transport is a transport.
 *
 * Two ECS fields were stored exactly as the record spelled them, so a question
 * with one answer had several keys and a column promised one layer and held
 * another. Measured over the 3,255-record parser corpus before the fix:
 *
 *     network.transport   24 distinct values — the IDENTICAL distribution to
 *                         network.protocol, because the normalizer assigned
 *                         `transport: protocol`. It held `http` ×36,
 *                         `https` ×15, `kerberos` ×7, `dns` ×6, `ssl/tls` ×5,
 *                         and `modbus`, `s7`, `ethernet/ip`. Its own
 *                         description is "The transport-layer protocol: tcp,
 *                         udp" and the data-field catalogue offers tcp/udp/icmp
 *                         as its samples, so `network.transport = "tcp"` — the
 *                         obvious way to ask for TCP flows — missed every
 *                         record whose source named the layer-7 protocol.
 *
 *     network.direction   `inbound` ×4 beside `Incoming` ×2: one direction,
 *                         counted as two. And its ingest list reads `dir`,
 *                         which in most logs is a DIRECTORY — `{dir:
 *                         "/var/log/nginx"}` stored that path as the direction
 *                         a connection went.
 *
 * After: transport holds 3 values (tcp ×151, udp ×21, icmp ×3) and direction
 * holds 2 (inbound ×6, outbound ×1).
 *
 * The vocabularies are read from server/ingestValueGuards.ts rather than copied
 * here, and the stored values are read from the corpus rather than restated, so
 * neither half of this gate can pass against a stale copy of the other.
 */
import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { parseLogLine } = await import("../server/logParsers");
const { normalizeParsedLine, normalizeLog } = await import("../server/logNormalizer");
const { NETWORK_TRANSPORTS, HTTP_METHODS, networkDirection, networkTransport, eventOutcome } = await import("../server/ingestValueGuards");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};
const at = (o: any, p: string) => p.split(".").reduce((c: any, k) => (c == null ? undefined : c[k]), o);
const ing = (rec: Record<string, unknown>, p: string) =>
  at(normalizeLog({ some_marker_zz: "m", ...rec }).normalizedPayload, p);

console.log("\none direction is one grouping key\n");

// ── 1. The corpus: every stored value is in its field's vocabulary ────────
const DIRECTIONS = new Set(["inbound", "outbound", "ingress", "egress", "internal", "external", "unknown"]);
{
  const dir = join(ROOT, "tests/fixtures/parser-corpus");
  const transports = new Map<string, number>(), directions = new Map<string, number>();
  const outcomes = new Map<string, number>(), methods = new Map<string, number>();
  let records = 0;
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".json"))) {
    const d = JSON.parse(readFileSync(join(dir, f), "utf8"));
    for (const r of (Array.isArray(d) ? d : (d.records ?? d.lines ?? [])) as any[]) {
      const line: string = typeof r === "string" ? r : r.line ?? "";
      if (!line) continue;
      let p: any;
      try { p = parseLogLine(line); } catch { continue; }
      if (!p) continue;
      records++;
      const np = normalizeParsedLine(p, undefined, line) as any;
      for (const [path, into] of [["network.transport", transports], ["network.direction", directions],
        ["event.outcome", outcomes], ["http.request.method", methods]] as const) {
        const v = at(np, path);
        if (v !== undefined && v !== null && v !== "") into.set(String(v), (into.get(String(v)) ?? 0) + 1);
      }
    }
  }
  ok(records >= 3000, `1: the corpus parsed (${records} records)`);
  // A gate over an empty set cannot fail, so the counts are asserted first.
  ok(transports.size >= 2 && [...transports.values()].reduce((a, b) => a + b, 0) >= 100,
    `1: the corpus stores transports to check (${[...transports.entries()].map(([v, n]) => `${v}×${n}`).join(", ")})`);
  ok(directions.size >= 1, `1: …and directions (${[...directions.entries()].map(([v, n]) => `${v}×${n}`).join(", ")})`);
  const badT = [...transports.keys()].filter((v) => !NETWORK_TRANSPORTS.has(v));
  ok(badT.length === 0, `1: every stored network.transport is a transport-layer protocol (${badT.join(", ")})`);
  const badD = [...directions.keys()].filter((v) => !DIRECTIONS.has(v));
  ok(badD.length === 0, `1: every stored network.direction is in ECS's vocabulary (${badD.join(", ")})`);
  // ONE ANSWER, ONE KEY: no two stored spellings may fold to the same value.
  const folded = new Map<string, string[]>();
  for (const v of directions.keys()) {
    const c = networkDirection(v) ?? v;
    folded.set(c, [...(folded.get(c) ?? []), v]);
  }
  const dupes = [...folded.entries()].filter(([, vs]) => vs.length > 1);
  ok(dupes.length === 0, `1: no direction is stored under two spellings (${dupes.map(([c, vs]) => `${c}: ${vs.join("/")}`).join("; ")})`);

  // The same two properties for the other two published vocabularies, read off
  // the corpus rather than restated: ECS's three outcomes and the IANA HTTP
  // method registry.
  const OUTCOMES = new Set(["success", "failure", "unknown"]);
  ok(outcomes.size >= 1 && methods.size >= 1,
    `1: the corpus stores outcomes and methods to check (${[...outcomes.keys()].join("/")} | ${[...methods.keys()].join("/")})`);
  const badO = [...outcomes.keys()].filter((v) => !OUTCOMES.has(v));
  ok(badO.length === 0, `1: every stored event.outcome is one of ECS's three (${badO.join(", ")})`);
  const badM = [...methods.keys()].filter((v) => !HTTP_METHODS.has(v));
  ok(badM.length === 0, `1: every stored http.request.method is in the IANA registry (${badM.join(", ")})`);
  const foldedO = new Map<string, string[]>();
  for (const v of outcomes.keys()) {
    const c = eventOutcome(v) ?? v;
    foldedO.set(c, [...(foldedO.get(c) ?? []), v]);
  }
  const dupO = [...foldedO.entries()].filter(([, vs]) => vs.length > 1);
  ok(dupO.length === 0, `1: no outcome is stored under two spellings (${dupO.map(([c, vs]) => `${c}: ${vs.join("/")}`).join("; ")})`);
  const dupM = [...methods.keys()].filter((v) => v !== v.toUpperCase());
  ok(dupM.length === 0, `1: every stored method is upper-cased, so GET and get are one key (${dupM.join(", ")})`);
}

// ── 2. The transport is not the protocol ─────────────────────────────────
{
  for (const p of ["http", "https", "kerberos", "dns", "ssl/tls", "modbus", "s7", "ethernet/ip", "rdp", "ftp"]) {
    ok(ing({ proto: p }, "network.transport") === undefined, `2: ${p} is not a transport (got ${JSON.stringify(ing({ proto: p }, "network.transport"))})`);
    ok(ing({ proto: p }, "network.protocol") === p, `2: …and network.protocol still holds it, as the source named it`);
  }
  for (const t of ["tcp", "udp", "icmp", "sctp", "gre", "esp"]) {
    ok(ing({ proto: t }, "network.transport") === t, `2: ${t} IS a transport (got ${JSON.stringify(ing({ proto: t }, "network.transport"))})`);
  }
  ok(ing({ proto: "TCP" }, "network.transport") === "tcp", "2: the case is folded, so TCP and tcp are one key");
  ok(networkTransport("icmpv6") === "ipv6-icmp" && networkTransport("ipv6_icmp") === "ipv6-icmp",
    "2: the three spellings of ICMPv6 are one transport");
  // NOT INFERRED: a record naming only an application protocol leaves the
  // transport empty rather than guessing tcp — DNS runs over both and HTTP/3
  // is UDP.
  ok(ing({ proto: "http" }, "network.transport") === undefined && ing({ proto: "dns" }, "network.transport") === undefined,
    "2: and no transport is inferred from an application protocol");
}

// ── 3. `dir` is usually a directory ──────────────────────────────────────
{
  for (const d of ["/var/log/nginx", "C:\\Windows\\Temp", "./relative/path", "/"]) {
    ok(ing({ dir: d }, "network.direction") === undefined, `3: ${d} is not a direction (got ${JSON.stringify(ing({ dir: d }, "network.direction"))})`);
  }
  ok(ing({ dir: "inbound" }, "network.direction") === "inbound", "3: …while `dir` naming a real direction is still read");
}

// ── 4. One direction, one key ────────────────────────────────────────────
{
  const same: [string[], string][] = [
    [["inbound", "Incoming", "INBOUND", "in", "rx", "received"], "inbound"],
    [["outbound", "Outgoing", "out", "tx", "sent"], "outbound"],
  ];
  for (const [spellings, canonical] of same) {
    for (const sp of spellings) {
      ok(ing({ direction: sp }, "network.direction") === canonical,
        `4: ${sp} is ${canonical} (got ${JSON.stringify(ing({ direction: sp }, "network.direction"))})`);
    }
  }
  for (const keep of ["ingress", "egress", "internal", "external", "unknown"]) {
    ok(ing({ direction: keep }, "network.direction") === keep, `4: ${keep} is itself — it is in ECS's own vocabulary`);
  }
  // A bare 0/1 is NOT mapped: some vendors number inbound first and others
  // outbound, and nothing on the record says which.
  for (const n of ["0", "1", "2"]) {
    ok(ing({ direction: n }, "network.direction") === undefined, `4: a bare ${n} is not mapped onto a direction`);
  }
  ok(ing({ direction: "sideways" }, "network.direction") === undefined, "4: and a word that is not a direction is refused");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ one direction is one grouping key");
