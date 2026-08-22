process.env.EXSIEM_OFFLINE ||= "true";
const { ensureRulesLoaded, _fullScanMatchIds } = await import("/home/user/ExSIEM-fixed/server/realtimePipeline.ts");
const { parseLogLine } = await import("/home/user/ExSIEM-fixed/server/logParsers.ts");
const { SCENARIOS } = await import("/home/user/ExSIEM-fixed/tests/detection-efficacy.scenarios.ts");
await ensureRulesLoaded(60000);
function measure(list) {
  let detected = 0, alerts = 0, worst = 0;
  for (const s of list) {
    const p = parseLogLine(s.line);
    const ev = { tenantId:"default", source:p.source??"unknown", level:p.level??"info", category:p.category??"general",
      message:p.message??"", sourceIp:p.sourceIp, destinationIp:p.destinationIp, user:p.user, action:p.action,
      protocol:p.protocol, rawPayload:{raw:s.line, parserUsed:p.parserUsed}, timestamp:new Date() };
    const n = _fullScanMatchIds(ev).size;
    if (n > 0) { detected++; alerts += n; worst = Math.max(worst, n); }
  }
  return { detected, alerts, mean: (alerts/detected).toFixed(3), worst };
}
const NEW = 22;
console.log("ALL      ", JSON.stringify(measure(SCENARIOS)));
console.log("PRE-2.1098", JSON.stringify(measure(SCENARIOS.slice(0, SCENARIOS.length - NEW))));
console.log("NEW ONLY ", JSON.stringify(measure(SCENARIOS.slice(-NEW))));
process.exit(0);
