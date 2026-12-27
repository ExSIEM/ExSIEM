/** ExSIEM — release regression test. */
/**
 * What a search result is told about itself follows what its events say
 * happened — not their category, and not which field a page happened to read.
 *
 * Release report on 2.1406.0 (2026-12-27), four confirmed defects:
 *
 *   EXSIEM-120-01  one successful sign-in (`action: allow`) was summarised as
 *                  "Authentication failures detected", with a recommendation to
 *                  review the lockout policy — because its category was
 *                  `authentication`.
 *   EXSIEM-120-04  the same event's retained seven-field payload was described
 *                  as "No raw payload retained" — because it had no `raw` line.
 *   EXSIEM-120-03  a source that had just pushed 72 stored events was told "no
 *                  source has sent anything" — because the push endpoint does
 *                  not pass through the per-line recorder that card lists.
 *   EXSIEM-120-02  the installer's retired stand-in AI left an enabled model row
 *                  at 127.0.0.1:11435; the home screen said "1 model ready" while
 *                  every analysis failed to connect.
 *
 *   npx tsx tests/a-summary-follows-the-outcome.test.ts
 */
import { readFileSync } from "node:fs";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const src = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), "utf8");

const { outcomeOf, isFirewallBlock, outcomeCounts, authFailureLine, firewallBlockLine } = await import("../server/lib/eventOutcome");
const { retainedPayload } = await import("../client/src/lib/retainedPayload");
const { judgeConfiguredSource, mergeConfiguredSources, QUIET_AFTER_MS } = await import("../server/logSourceOnboarding");
const ai = await import("../server/lib/aiModelReadiness");

const auth = (o: Record<string, unknown>) => ({ category: "authentication", level: "info", ...o });

console.log("\n1. EXSIEM-120-01 — an authentication event is a failure only when it failed");
{
  const reported = auth({ action: "allow", message: "ExSIEM_Public_Install_119 sign-in", rawPayload: { action: "success", level: "info" }, normalizedPayload: { event: { type: "allowed" } } });
  ok(outcomeOf(reported) === "success", "the reported event (action allow, payload action success) is a success");
  const only = outcomeCounts([reported]);
  ok(authFailureLine(only) === null, "a success-only result gets no failure sentence");
  ok(only.authSuccesses === 1 && only.authFailures === 0 && only.authEvents === 1, "…and is counted as one success");

  ok(outcomeOf(auth({ action: "deny" })) === "failure" && outcomeOf(auth({ action: "blocked" })) === "failure", "action deny / blocked is a failure");
  ok(outcomeOf(auth({ normalizedPayload: { event: { outcome: "failure" } } })) === "failure", "normalized event.outcome = failure is a failure");
  ok(outcomeOf(auth({ normalizedPayload: { "event.outcome": "success" } })) === "success", "a flat event.outcome key is read too");
  ok(outcomeOf(auth({ normalizedPayload: { event: { code: "4625" } } })) === "failure" && outcomeOf(auth({ normalizedPayload: { event: { code: 4624 } } })) === "success", "Windows 4625 is a failure, 4624 a success");
  ok(outcomeOf(auth({ message: "Failed password for root from 203.0.113.9 port 22 ssh2" })) === "failure", "with no stated outcome the message decides: Failed password");
  ok(outcomeOf(auth({ message: "Accepted publickey for deploy from 10.0.0.4" })) === "success", "…Accepted publickey");
  ok(outcomeOf(auth({ message: "pam_unix(sshd:session): session closed for user bob" })) === "unknown", "an event that does not say is unknown — never a failure");
  ok(outcomeOf(auth({ action: "allow", message: "previous attempt failed; now accepted" })) === "success", "a stated outcome outranks a word in the message");

  const mixed = outcomeCounts([reported, auth({ action: "deny" }), auth({ message: "Failed password for admin" }), auth({ message: "session closed" }), { category: "web", action: "deny" }]);
  ok(mixed.authFailures === 2 && mixed.authSuccesses === 1 && mixed.authUnknown === 1 && mixed.authEvents === 4, `mixed results are counted, not generalised  [${JSON.stringify(mixed)}]`);
  ok(authFailureLine(mixed) === "Authentication failures detected (2 of 4 authentication events)", `the sentence states the count  [${authFailureLine(mixed)}]`);
  ok(authFailureLine(outcomeCounts([auth({ message: "session closed" })])) === null, "an unknown-only result gets no failure sentence");

  ok(isFirewallBlock({ category: "firewall", action: "block" }) && !isFirewallBlock({ category: "firewall", action: "allow" }), "a firewall event is a block when its action says so");
  ok(isFirewallBlock({ category: "firewall", message: "DENY tcp 203.0.113.4:4433 -> 10.0.0.5:443" }) && !isFirewallBlock({ category: "firewall", message: "ACCEPT tcp 10.0.0.4 -> 10.0.0.5" }), "…or, with no action, when its line does");
  ok(firewallBlockLine(outcomeCounts([{ category: "firewall", action: "allow" }])) === null, "allowed flows are not \"Firewall blocks observed\"");
  ok(firewallBlockLine(outcomeCounts([{ category: "firewall", action: "drop" }, { category: "firewall", action: "allow" }])) === "Firewall blocks observed (1 of 2 firewall events)", "one block of two says one of two");

  const routes = src("server/routes.ts");
  const fn = routes.slice(routes.indexOf("function buildThreatAnalysis(result: any)"), routes.indexOf("// Process Fluent Bit logs through AI pipeline"));
  ok(!/categories\.includes\("authentication"\)/.test(fn) && !/categories\.includes\("firewall"\)/.test(fn), "the summary no longer reads authentication or firewall off the category");
  ok(/const seen: OutcomeCounts = basis\?\.outcomes \?\? outcomeCounts\(rows as any\[\]\)/.test(fn), "it counts outcomes — from the pre-projection capture when a projection stripped the fields");
  ok(/if \(seen\.authFailures > 0\) recommendations\.push\("Review account lockout policies"\)/.test(fn), "the lockout recommendation needs a failure");
  ok(/outcomes: outcomeCounts\(rows\.slice\(0, n\)\)/.test(src("server/exqlEngine.ts")), "the engine captures outcomes before `table`/`fields` removes action and payload");
}

console.log("\n2. EXSIEM-120-04 — a retained payload is shown as what it is");
{
  const structured = retainedPayload({ level: "info", action: "success", source: "qa", message: "m", category: "authentication", sourceIp: "10.0.0.1", timestamp: "2026-12-27T06:09:45Z" });
  ok(structured.kind === "structured" && structured.fields === 7 && /"action": "success"/.test(structured.json), "the reported seven-field object is retained structured input, shown as JSON");
  const line = retainedPayload({ raw: "<34>Dec 27 06:09:45 host sshd[1]: Failed password", parsedBy: "syslog" });
  ok(line.kind === "line" && line.text.startsWith("<34>"), "a `raw` line is the verbatim line");
  ok(retainedPayload({ _raw: "line a" }).kind === "line" && retainedPayload({ event: { original: "line b" } }).kind === "line" && retainedPayload("line c").kind === "line", "…under the alternate names shippers use, and as a bare string");
  for (const empty of [null, undefined, {}, { raw: "" }, { raw: "   ", note: null }, "", 7]) ok(retainedPayload(empty).kind === "absent", `nothing retained is absent  [${JSON.stringify(empty)}]`);
  const page = src("client/src/pages/log-search.tsx");
  ok(/const kept = retainedPayload\(log\.rawPayload\);/.test(page) && !/log\.rawPayload\?\.raw \?/.test(page), "Log Search asks what was retained and no longer tests for `raw` alone");
  ok(/kept\.kind === "structured"[\s\S]{0,700}Retained input[\s\S]{0,200}there is no verbatim line for it/.test(page), "a structured payload is labelled as retained input, not as the original line");
  ok(/data-testid=\{`text-no-raw-\$\{log\.id\}`\}/.test(page), "and \"No raw payload retained\" is kept for the event that has none");
}

console.log("\n3. EXSIEM-120-03 — a source that sent data is not told it sent none");
{
  const now = Date.parse("2026-12-27T06:15:00Z");
  const qa = { name: "QA push source", lastEventAt: "2026-12-27T06:09:45.242Z", eventsReceived: 72, eventsLastHour: 72, eventsDropped: 0 };
  const judged = judgeConfiguredSource(qa, now)!;
  ok(judged.verdict === "working" && judged.stored === 72 && /72 events accepted and stored/.test(judged.summary), `the reported source reads as working, 72 stored  [${judged.summary.slice(0, 60)}]`);
  ok(judged.measured === false && /not measured/.test(judged.summary) && judged.recognisedPct === null, "it says per-line parsing is not measured, and claims no parser figures");
  const merged = mergeConfiguredSources({ sources: [], windowHours: 24 }, [qa], { now });
  ok(merged.sources.length === 1, "an empty recorder no longer means an empty list");
  ok(judgeConfiguredSource({ ...qa, lastEventAt: new Date(now - QUIET_AFTER_MS - 60_000) }, now)!.verdict === "quiet", "a source last heard over an hour ago is quiet");
  ok(judgeConfiguredSource({ ...qa, eventsReceived: 0, eventsDropped: 9 }, now)!.verdict === "all_dropped", "a source whose every event was refused says so");
  ok(judgeConfiguredSource({ ...qa, lastEventAt: null }, now) === null && judgeConfiguredSource({ ...qa, eventsReceived: 0 }, now) === null, "a configured source that never sent is not listed as one that did");
  ok(mergeConfiguredSources({ sources: [], windowHours: 24 }, [{ ...qa, lastEventAt: new Date(now - 30 * 3_600_000) }], { now }).sources.length === 0, "nor one last heard outside the window");
  const measured = { source: "qa push source", lastSeen: new Date(now).toISOString(), received: 72, stored: 70, dropped: 2, parser: "json", recognisedPct: 100, verdict: "working" as const, summary: "Working: 70 stored", fix: null };
  const both = mergeConfiguredSources({ sources: [measured], windowHours: 24 }, [qa], { now });
  ok(both.sources.length === 1 && both.sources[0].stored === 70, "a source the recorder did see is listed once, from the recorder — no double count");
  const route = src("server/routes/logSourceOnboardingRoutes.ts");
  ok(/res\.json\(mergeConfiguredSources\(sourceStatus\(tenantId, \{ since \}\), configured, \{ since \}\)\)/.test(route) && /eq\(logIngestionSources\.tenantId, tenantId\)/.test(route), "GET /api/log-sources/status merges the tenant's configured sources");
  ok(/No source has sent anything to this server in the last \{data\.windowHours\} hours/.test(src("client/src/components/logsources/GetLogsIn.tsx")), "the empty state names its window, not \"since it started\"");
}

console.log("\n4. EXSIEM-120-02 — an enabled model is not a ready model");
{
  const refused = async (h: string, p: number) => ({ ok: false as const, reason: `nothing is listening on ${h}:${p}` });
  const open = async () => ({ ok: true as const });
  const mock = { id: "m1", name: "gpt-4o", modelType: "local", endpoint: "http://127.0.0.1:11435/v1", isEnabled: true };
  ai._resetReadinessCacheForTest();
  const r = await ai.modelReadiness([mock], { probe: refused });
  ok(r.enabled === 1 && r.ready === 0 && r.unreachable[0]?.name === "gpt-4o" && /nothing is listening on 127\.0\.0\.1:11435/.test(r.unreachable[0].reason), `the reported row: enabled 1, ready 0, with the reason  [${r.unreachable[0]?.reason}]`);
  ai._resetReadinessCacheForTest();
  const live = await ai.modelReadiness([{ ...mock, endpoint: "http://127.0.0.1:11434" }, { id: "c", name: "claude", modelType: "commercial", endpoint: null, isEnabled: true }, { id: "off", name: "x", endpoint: "http://10.0.0.9:1", isEnabled: false }], { probe: open });
  ok(live.total === 3 && live.enabled === 2 && live.ready === 2 && live.unverified === 1, `a reachable local model is ready; a hosted model with no endpoint is ready but unverified; a disabled one is neither  [${JSON.stringify(live).slice(0, 80)}]`);
  let probes = 0;
  ai._resetReadinessCacheForTest();
  const counting = async () => { probes++; return { ok: true as const }; };
  await ai.modelReadiness([mock], { probe: counting, now: 1_000 }); await ai.modelReadiness([mock], { probe: counting, now: 30_000 }); await ai.modelReadiness([mock], { probe: counting, now: 90_000 });
  ok(probes === 2, `a status refresh inside a minute reuses the last check  [${probes} probes for 3 reads]`);
  ok(ai.endpointAddress("https://ai.example.test/v1")?.port === 443 && ai.endpointAddress("http://[::1]:11434")?.host === "::1" && ai.endpointAddress("not a url") === null, "endpoint → host and port");

  const disabled: string[] = [];
  const disable = async (id: string) => { disabled.push(id); };
  const rows = [
    mock,
    { id: "theirs-name", name: "llama3", modelType: "local", endpoint: "http://127.0.0.1:11435/v1", isEnabled: true },
    { id: "theirs-host", name: "gpt-4o", modelType: "local", endpoint: "http://10.0.0.7:11435/v1", isEnabled: true },
    { id: "theirs-type", name: "gpt-4o", modelType: "commercial", endpoint: "http://127.0.0.1:11435/v1", isEnabled: true },
    { id: "real", name: "qwen2.5:7b", modelType: "local", endpoint: "http://127.0.0.1:11434", isEnabled: true },
    { id: "already-off", name: "gpt-4o", modelType: "local", endpoint: "http://localhost:11435", isEnabled: false },
  ];
  const gone = await ai.retireMockAiRegistrations(rows, disable, refused);
  ok(gone.join() === "m1" && disabled.join() === "m1", `only the stand-in's own registration is disabled  [${gone.join()}]`);
  disabled.length = 0;
  ok((await ai.retireMockAiRegistrations(rows, disable, open)).length === 0 && disabled.length === 0, "and not even that one when something answers on the port: it is the operator's");
  ok(ai.isMockAiRegistration({ ...mock, endpoint: "http://localhost:11435/" }) && !ai.isMockAiRegistration({ ...mock, endpoint: "http://127.0.0.1:11435/v1/chat" }), "the signature is the exact loopback endpoint");

  const boot = src("server/index.ts");
  ok(boot.indexOf("retireMockAiRegistrations(await db.select().from(aiModels)") > 0 && boot.indexOf("retireMockAiRegistrations(await db.select().from(aiModels)") < boot.indexOf("autoDiscoverLocalAi().then("), "boot retires it before local AI discovery assigns models");
  ok(/set\(\{ isEnabled: false, description: note \}\)/.test(boot), "by disabling the row with a note — not deleting it");
  const routes = src("server/routes.ts");
  ok(/const readiness = await modelReadiness\(aiModels as any\[\]\), activeModels = readiness\.enabled;/.test(routes) && /aiModelsReady: readiness\.ready, aiModelsUnreachable: readiness\.unreachable/.test(routes), "/api/system/status reports ready and unreachable beside enabled");
  const home = src("client/src/pages/home.tsx");
  ok(/systemStatus\?\.aiModelsReady \?\? systemStatus\?\.aiModelsActive \?\? 0\}\/\$\{systemStatus\?\.aiModelsTotal/.test(home), "the home tile's \"inference ready\" figure is the ready count");
  ok(/ok: \(systemStatus\?\.aiModelsReady \?\? systemStatus\?\.aiModelsActive \?\? 0\) > 0/.test(home) && /unreachable: \$\{down\[0\]\.reason\}/.test(home), "the Operations Center line is green only for a reachable model, and names the one that is not");
  ok(/const active = systemStatus\.aiModelsReady \?\? systemStatus\.aiModelsActive \?\? 0;/.test(src("client/src/pages/dashboard.tsx")), "the dashboard's AI tile too");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a-summary-follows-the-outcome: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
