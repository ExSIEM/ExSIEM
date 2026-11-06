/**
 * A structured producer's fields must survive the pipeline, whichever spelling
 * it uses and whichever transport it arrives on.
 *
 * WHAT WAS WRONG. `pick()` in the normalizer is CASE-SENSITIVE — getNestedValue
 * does a plain `obj[path]` — so every spelling has to be listed literally. The
 * source list carried camelCase `sourceIp`; the destination list carried
 * `dst`, `dst_ip`, `dstip`, `destination_ip`, `dest_ip` and NO camelCase form,
 * and neither port list carried one. A JSON producer using the obvious
 * camelCase pair therefore had its source address extracted and its destination
 * address and port silently left in raw_payload.
 *
 * Measured end to end against a live server and PostgreSQL 16, same event, same
 * webhook route:
 *
 *   shipped   source_ip 198.51.100.10   destination_ip (empty)   port (empty)
 *   fixed     source_ip 198.51.100.10   destination_ip 203.0.113.80   port 8443
 *
 * That reads as a search bug — `sourceIp:` works, `destinationIp:` returns
 * nothing — and it is an ingest one.
 *
 * WHY THE FIX IS IN THE NORMALIZER. Build 57's pipeline audit (PIPE-001) found
 * it and repaired the two webhook mappers. The asymmetry is in
 * server/logNormalizer.ts, which syslog, OTLP, HEC, the agent path and both
 * webhook paths all share — so repairing two call sites left every other path
 * losing the same field. The mapper-level fallbacks are kept as
 * defence-in-depth; the list is the fix.
 *
 * Usage: npx tsx tests/pipeline-field-extraction.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { randomBytes } from "crypto";
import { readRouteSource } from "./_route-source";
import { EXNORM_INGEST } from "../shared/exnorm";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
// The normalizer's module graph reaches server/db, which throws on an unset
// DATABASE_URL at import time. Nothing here queries; no connection is opened.
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

async function main(): Promise<void> {
  const { normalizeLog } = await import("../server/logNormalizer");

  console.log("\n=== every spelling of an address pair extracts BOTH ends ===");
  {
    // The defect was an asymmetry, so the assertion is symmetric: a producer
    // that spells its source one way spells its destination the same way, and
    // both must land. Testing only one end is how the gap survived.
    const pairs: Array<[string, string, string]> = [
      ["camelCase",     "sourceIp",   "destinationIp"],
      ["snake_case",    "source_ip",  "destination_ip"],
      ["short",         "src",        "dst"],
      ["short_ip",      "src_ip",     "dst_ip"],
      ["squashed",      "srcip",      "dstip"],
      ["abbreviated",   "sourceIp",   "destIp"],
      ["abbrev_snake",  "source_ip",  "dest_ip"],
    ];
    for (const [name, srcKey, dstKey] of pairs) {
      const r: any = normalizeLog({ [srcKey]: "198.51.100.10", [dstKey]: "203.0.113.80" });
      ok(r.sourceIp === "198.51.100.10" && r.destinationIp === "203.0.113.80",
        `${name} (${srcKey}/${dstKey}) → src ${r.sourceIp ?? "—"}, dst ${r.destinationIp ?? "—"}`);
    }
  }

  console.log("\n=== and every spelling of a port ===");
  {
    const ports: Array<[string, string]> = [
      ["camelCase",   "destinationPort"],
      ["snake_case",  "destination_port"],
      ["short",       "dpt"],
      ["dst_port",    "dst_port"],
    ];
    for (const [name, key] of ports) {
      const r: any = normalizeLog({ sourceIp: "198.51.100.10", destinationIp: "203.0.113.80", [key]: 8443 });
      ok(r.port === 8443, `${name} (${key}) → port ${r.port ?? "—"}`);
    }
    const src: any = normalizeLog({ sourcePort: 51000 });
    ok(src.port === 51000, `camelCase sourcePort still resolves when there is no destination port  [${src.port ?? "—"}]`);
  }

  console.log("\n=== the fix is in the shared normalizer, not only at two call sites ===");
  {
    const norm = read("server/logNormalizer.ts");
    // The alias lists used to be literal arrays in doNormalize(); since ExNorm
    // (2026-09-27) every key list comes from the model — shared/exnorm.ts, each
    // field's `ingest`, read here through the same EXNORM_INGEST table the
    // normalizer picks from. The old regex matched nothing and these three
    // assertions were red for nine days behind an earlier failure in the same
    // CI job; the property they pin is unchanged.
    // Audit 110 ING-08: read through pickEndpointIp, which takes the first
    // spelling holding a VALID address from the same ExNorm list.
    ok(/const sourceIp = pickEndpointIp\(raw, I\["source\.ip"\]\)/.test(norm)
       && /const destinationIp = pickEndpointIp\(raw, I\["destination\.ip"\]\)/.test(norm),
      "the normalizer reads both address lists from the ExNorm ingest table");
    const srcList = EXNORM_INGEST["source.ip"] ?? [];
    const dstList = EXNORM_INGEST["destination.ip"] ?? [];
    ok(srcList.includes("sourceIp"), "the source alias list carries the camelCase spelling");
    ok(dstList.includes("destinationIp"), "…and so does the destination list, which is what was missing");
    ok(dstList.includes("destIp"), "…including the abbreviated camelCase form");
    // pick() is a literal property read, so a missing spelling is a silent miss
    // rather than a near-match. Keep that fact next to the lists.
    ok(/pick\(\) is CASE-SENSITIVE/.test(norm),
      "…and the reason a spelling has to be listed literally is recorded where the lists are");
  }

  console.log("\n=== the webhook mappers keep their own fallbacks (defence in depth) ===");
  {
    // Both mappers used to assemble their row inline, each with its own
    // fallback; the row is now ONE function, server/lib/pushIngestRow.ts,
    // which both call — so the fallback is pinned where it lives, and the
    // two call sites are pinned to still go through it.
    const row = read("server/lib/pushIngestRow.ts");
    const siem = read("server/routes/productionSiem.ts");
    const fallback = row.match(/destinationIp:\s*(?:endpointIp\()?norm\.destinationIp\)? \?\?/g) ?? [];
    const callers = siem.match(/pushedLogRow\(/g) ?? [];
    ok(fallback.length >= 1 && callers.length >= 2,
      `both structured webhook mappers fall back to the raw destination aliases (${fallback.length} fallback in the shared row, ${callers.length} mappers calling it)`);
  }

  console.log("\n=== the agent transport carries its structured fields into the shared writer ===");
  {
    const routes = readRouteSource();
    // The agent mapper forwarded only sourceIp and raw metadata, so an analyst
    // could search the message marker but not destination, user, action,
    // protocol, port or process — the fields an agent is uniquely able to
    // report. Verified live: an agent event now persists all of them plus
    // normalized_payload->process->name.
    const iface = routes.slice(routes.indexOf("export interface IngestableLog"), routes.indexOf("export interface IngestableLog") + 1200);
    for (const f of ["port?: number", "protocol?: string", "action?: string", "normalizedPayload?: any"]) {
      ok(iface.includes(f), `IngestableLog carries ${f.split("?")[0]} from a structured transport`);
    }

    // The pre-minted id is the event's own since audit 110 ING-18 (mintAgentId).
    // The mapping ends at the row it pushes; read exactly that object rather than a
    // fixed byte window (the 2.1405.0 OTLP-relay normalization pushed it past 3000).
    const mapAt = routes.indexOf("const preLogId = mintAgentId(");
    const pushAt = routes.indexOf("gatedEntries.push({", mapAt);
    const rowEnd = pushAt > mapAt ? routes.indexOf("});", pushAt) + 3 : -1;
    const agentPush = mapAt >= 0 && rowEnd > 0 ? routes.slice(mapAt, rowEnd) : "";   // the whole mapper
    const agentRow = mapAt >= 0 && rowEnd > 0 ? routes.slice(pushAt, rowEnd) : "";     // the row it stores
    ok(agentRow.length > 0, "the agent mapper builds its row with gatedEntries.push({…})");
    for (const f of ["destinationIp", "user", "action", "protocol", "port", "normalizedPayload"]) {
      ok(new RegExp(`\\b${f}\\b`).test(agentRow), `the agent mapper maps ${f}`);
    }
    ok(/metadata\?\.process/.test(agentPush),
      "…and preserves process metadata into the ECS tree, which is what makes process: searchable");

    // The record's own value wins its column and the parser fills what the record
    // left empty (Ingest D4, docs/EXNORM.md): the writer is receivedRowColumns on
    // the merge the generic and batch routes share. It used to be the other way
    // round, and a conflicting address in the text replaced the record's.
    ok(/const cols = receivedRowColumns\(log, gate\);/.test(routes), "processIngestedLogs builds its columns with receivedRowColumns");
    const merge = read("server/lib/pushIngestRow.ts");
    for (const f of ["user", "action", "port", "protocol"]) {
      ok(new RegExp(`${f}: row\\.${f} \\?\\? gate\\.parsedFields\\.${f}`).test(merge),
        `the merge prefers the record's ${f} and falls back to the parser's, not the other way round`);
    }
    ok(/sourceIp: preferStructuredIp\(row\.sourceIp, gate\.parsedFields\.sourceIp\)/.test(merge) && /destinationIp: preferStructuredIp\(row\.destinationIp, gate\.parsedFields\.destinationIp\)/.test(merge),
      "…the addresses through preferStructuredIp (a malformed structured value never blanks the column)");
    ok(/normalizedPayload: mergeNormalizedPayload\(gate\.normalizedPayload, mergeNormalizedPayload\(columnsDocument\(log\), log\.normalizedPayload\)\)/.test(merge),
      "…and merges the ECS trees leaf by leaf with the record's winning on conflict, the record's typed fields in the document too");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} pipeline-field-extraction: ${passed} passed, ${failed} failed`);
  if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
