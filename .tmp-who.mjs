process.env.EXSIEM_OFFLINE ||= "true";
const { ensureRulesLoaded, _fullScanMatchIds } = await import("/home/user/ExSIEM-fixed/server/realtimePipeline.ts");
const { parseLogLine } = await import("/home/user/ExSIEM-fixed/server/logParsers.ts");
const { db } = await import("/home/user/ExSIEM-fixed/server/db.ts");
const { sql } = await import("drizzle-orm");
await ensureRulesLoaded(60000);
const r = await db.execute(sql`SELECT id, name FROM correlation_rules WHERE tenant_id='default'`);
const byId = new Map((r?.rows ?? r).map(x=>[String(x.id), x.name]));
const { SCENARIOS } = await import("/home/user/ExSIEM-fixed/tests/detection-efficacy.scenarios.ts");
const want = SCENARIOS.slice(-20);
for (const s of want) {
  const p = parseLogLine(s.line);
  const ev = { tenantId:"default", source:p.source??"unknown", level:p.level??"info", category:p.category??"general",
    message:p.message??"", sourceIp:p.sourceIp, destinationIp:p.destinationIp, user:p.user, action:p.action,
    protocol:p.protocol, rawPayload:{raw:s.line, parserUsed:p.parserUsed}, timestamp:new Date() };
  const ids = [..._fullScanMatchIds(ev)].map(i=>byId.get(String(i)) ?? String(i));
  console.log(`\n${s.desc}\n   -> ${ids.join(" | ") || "(NONE)"}`);
}
process.exit(0);
