// Mirrors tools/bench-false-positives.ts EXACTLY, including application,
// hostname and port: a `message` condition is evaluated against a haystack
// WIDER than the parsed message.
import * as rp from "./server/realtimePipeline";
import { parseLogLine } from "./server/logParsers";
import fs from "fs";
await rp.ensureRulesLoaded(60_000);
const snap: any[] = (rp as any)._compiledRulesSnapshot();
for (const raw of JSON.parse(fs.readFileSync(process.argv[2], "utf8")) as string[]) {
  const p: any = parseLogLine(raw);
  const ev: any = { tenantId: "default", source: p?.source ?? "unknown", level: p?.level ?? "info",
    category: p?.category ?? "general", message: p?.message ?? "", sourceIp: p?.sourceIp,
    destinationIp: p?.destinationIp, user: p?.user, action: p?.action, protocol: p?.protocol,
    application: p?.application, hostname: p?.hostname, port: p?.port,
    rawPayload: { raw }, timestamp: new Date() };
  const names = [...rp._fullScanMatchIds(ev)].map(id => snap.find(r => String(r.id) === String(id))?.name ?? id);
  console.log(`\n${names.length ? "HIT " : "MISS"} ${raw.slice(0, 116)}`);
  if (!names.length) console.log(`      parsed.message="${String(p?.message).slice(0, 108)}"`);
  for (const n of names) console.log(`      → ${n}`);
}
process.exit(0);
