/** ExSIEM — release regression test. */
/**
 * Natural-language search: the classifier, the built-in translator and the
 * model generator, each pinned to what the ExQL ENGINE reads back — not to
 * the strings they emit.
 *
 * Run on 2026-10-08 against the Log Search page's own twelve sample
 * questions, the built-in translator (then a private function inside
 * server/routes.ts, reachable only by booting the server) handed nine of
 * them to the engine VERBATIM — its boolean-passthrough test matched the
 * English word "and" — so "Search for SQL injection and web application
 * attacks" ran as two contradictory `message contains` phrases. "brute force
 * attacks in the last hour" became `category=brute_force`, a value no parser
 * writes; "logins in the last 15 minutes" silently widened to 24 hours;
 * "top 10 domains queried" grouped by source IP; "powershell executions on
 * srv-db-01" kept neither the process nor the host. The classifier, for its
 * part, called "firewall denies in the last 2 weeks", "linux ssh failures"
 * and "top 5 processes by host" ExQL, so in Ask AI the model was never
 * consulted for them. And the learned cache recorded the EXECUTED query —
 * dropdown filters and July date bounds injected — so an exact repeat
 * replayed a stale window and inserted a new row each time.
 *
 * Sections:
 *   1. looksLikeExQL: prose is prose, typed ExQL is ExQL
 *   2. the translator, read back through parseExQLQuery
 *   3. every topic lead word is a source the engine recognises
 *   4. generateExQL: fallback reasons, a null tenant, the grounded prompt
 *   5. the route, the page and the docs carry the contract
 *
 * DB-free: the generator is exercised with a mocked provider and no tenant,
 * so the learned store is never touched.
 *
 * Run: npx tsx tests/nl-search-heuristic.test.ts
 */
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0;
let failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string): string => readFileSync(new URL(`../${p}`, import.meta.url), "utf8");

interface ParsedLike {
  source?: string;
  filters?: Array<{ field: string; operator: string; value: unknown }>;
  pipes?: Array<{ type: string; args: Record<string, unknown> }>;
  timeRange?: { start?: Date; end?: Date };
}

async function main(): Promise<void> {
  const T = await import("../server/nlHeuristicTranslator");
  const E = await import("../server/exqlEngine");
  const G = await import("../server/exqlGenerator");
  const { aiModelProvider } = await import("../server/aiModelProvider");

  const parse = (exql: string): ParsedLike => E.parseExQLQuery(exql) as ParsedLike;
  const tr = (nl: string, filters: Record<string, string> = { timeRange: "24h" }): { exql: string; p: ParsedLike } => {
    const exql = T.translateNaturalLanguageToExQL(nl, filters);
    return { exql, p: parse(exql) };
  };
  const virtualOf = (p: ParsedLike): string | null =>
    p.filters?.find((f) => f.field.startsWith("_virtual_"))?.field.replace("_virtual_", "") ?? null;
  const has = (p: ParsedLike, field: string, value?: string | number, operator?: string): boolean =>
    (p.filters ?? []).some((f) => f.field === field && (value === undefined || String(f.value).toLowerCase() === String(value).toLowerCase()) && (operator === undefined || f.operator === operator));
  const pipe = (p: ParsedLike, type: string): Record<string, unknown> | undefined => p.pipes?.find((x) => x.type === type)?.args;
  const minutes = (p: ParsedLike): number | null =>
    p.timeRange?.start && p.timeRange?.end ? Math.round((p.timeRange.end.getTime() - p.timeRange.start.getTime()) / 60000) : null;
  const sameWindow = (p: ParsedLike, token: string): boolean => {
    const ref = E.parseTimeRange(token);
    return !!p.timeRange?.start && !!ref.start && Math.abs(p.timeRange.start.getTime() - ref.start.getTime()) < 5000
      && !!p.timeRange?.end && !!ref.end && Math.abs(p.timeRange.end.getTime() - ref.end.getTime()) < 5000;
  };

  // ───────────────────────────────────────────────────────────────────────
  console.log("\n=== 1. looksLikeExQL: a sentence is a sentence, even when it opens with a source word ===");
  const prose = [
    "firewall denies in the last 2 weeks", "linux ssh failures", "dns queries to evil.com",
    "top 5 processes by host", "rare 5 user agents", "top 10 destination ports",
    "where did jdoe log in from", "web requests to the admin page", "cloud logins from new countries",
    "email from the ceo last week", "auth failures for the finance team", "vpn sessions over the weekend",
  ];
  for (const q of prose) ok(!G.looksLikeExQL(q), `prose → natural language: ${JSON.stringify(q)}`);
  const typed = [
    "firewall last 1h", "dns evil.com", "logs INCIDENT last 7d", "auth user:bob", "top 10 sourceIp",
    "rare 5 user", "count by hostname", "count by process_name, hostname", "firewall action=block last 1h",
    "logs | top 5 user", 'message:"prod-audit-edge-01"', "SELECT * FROM logs LIMIT 10",
    "logs mimikatz OR psexec last 24h", "timeline", "src:10.0.0.1 last 1h", "ssh last 15m", "linux sshd",
  ];
  for (const q of typed) ok(G.looksLikeExQL(q), `typed ExQL stays ExQL: ${JSON.stringify(q)}`);

  // ───────────────────────────────────────────────────────────────────────
  console.log("\n=== 2. the built-in translator, read back through the engine's own parser ===");
  {
    // The page's own sample questions, read from the page so the two cannot drift.
    const page = read("client/src/pages/log-search.tsx");
    const block = /const sampleQueries = \[([\s\S]*?)\];/.exec(page)?.[1] ?? "";
    const samples = Array.from(block.matchAll(/"([^"]+)"/g)).map((m) => m[1]);
    ok(samples.length >= 10, `the page offers sample questions (${samples.length})`);
    for (const nl of samples) {
      const { exql, p } = tr(nl);
      const v = E.validateExQL(exql);
      const sentenceAsPhrase = (p.filters ?? []).some((f) => f.field === "message" && / /.test(String(f.value)) && !/^"/.test(exql.split(String(f.value))[0].slice(-1)));
      const structured = p.source !== "logs" || (p.filters ?? []).length > 0 || (p.pipes ?? []).length > 0;
      ok(exql !== nl.trim() && v.valid && structured && !sentenceAsPhrase,
        `sample: ${JSON.stringify(nl)} → ${exql}`);
    }
  }
  {
    const { exql, p } = tr("Search for SQL injection and web application attacks");
    ok(virtualOf(p) === "waf" && !has(p, "message"), `"and" in a sentence is not a boolean operator: ${exql}`);
    ok(tr("firewall blocks and proxy denials").exql !== "firewall blocks and proxy denials", "a lowercase and never returns the sentence verbatim");
    ok(tr("mimikatz OR psexec").exql === "mimikatz OR psexec", "an UPPER-CASE OR is a keyword expression and passes through");
  }
  {
    const { exql, p } = tr("Show me all firewall blocks and proxy denials");
    ok(virtualOf(p) === "firewall" && has(p, "action", "block"), `firewall + action: ${exql}`);
  }
  {
    const { exql, p } = tr("brute force attacks in the last hour");
    ok(virtualOf(p) === "bruteforce" && !has(p, "category"), `a topic is the engine's fuzzy source, never an exact category: ${exql}`);
    ok(minutes(p) === 60, `"in the last hour" is one hour (${minutes(p)} min)`);
  }
  {
    const { exql, p } = tr("ransomware activity this week");
    ok(virtualOf(p) === "ransomware" && sameWindow(p, "this week"), `"this week" is the engine's own week-to-date: ${exql}`);
  }
  {
    const { exql, p } = tr("any C2 beacons yesterday");
    ok(virtualOf(p) === "c2" && sameWindow(p, "yesterday"), `"yesterday" is the engine's yesterday, not last 48h: ${exql}`);
  }
  {
    const { exql, p } = tr("show me errors from yesterday");
    ok(has(p, "level", "error") && sameWindow(p, "yesterday"), `errors from yesterday: ${exql}`);
  }
  {
    const { exql, p } = tr("logins in the last 15 minutes");
    ok(virtualOf(p) === "auth" && minutes(p) === 15, `minutes are a unit (${minutes(p)} min): ${exql}`);
  }
  {
    const { exql, p } = tr("firewall denies in the last 2 weeks");
    ok(virtualOf(p) === "firewall" && has(p, "action", "deny") && minutes(p) === 14 * 24 * 60, `weeks are a unit: ${exql}`);
  }
  ok(minutes(tr("events in the last three days").p) === 3 * 24 * 60, "number words count (three days)");
  ok(minutes(tr("errors in the past 6 hours").p) === 6 * 60, "\"past\" reads like \"last\"");
  ok(sameWindow(tr("failed logins today").p, "today"), "\"today\" is the engine's today");
  {
    const { exql, p } = tr("top 10 destination ports");
    const a = pipe(p, "top");
    ok(a?.field === "port" && a?.n === 10, `a field named in prose resolves (destination ports → ${String(a?.field)}): ${exql}`);
  }
  // WAS `=== "domain"`, which is not a field a log row carries: the engine
  // accepts `domain` in a `where` filter as a text shortcut over several
  // columns, so `top 5 domain` answered ONE unlabelled bucket holding every
  // matched row. This assertion pinned that. The DNS question name is where the
  // ingest pipeline puts a queried domain.
  ok(pipe(tr("top 10 domains queried").p, "top")?.field === "np.dns.question.name",
    "top 10 domains queried → the DNS question name, which groups");
  ok(JSON.stringify(pipe(tr("count by event id").p, "stats")?.byFields ?? pipe(tr("count by event id").p, "count")) .includes("np.winlog.event_id"), "count by event id → the Windows event id (ExNorm)");
  {
    const { exql, p } = tr("top 5 processes by host");
    const a = pipe(p, "stats");
    // Second key WAS `hostname` — see above. And the N was dropped entirely:
    // `top 5 processes by host` became `count by process_name, hostname` with no
    // ordering and no limit, so "top 5" returned every pair in engine order.
    ok(JSON.stringify(a?.byFields) === JSON.stringify(["np.process.name", "np.host.name"]),
      `two dimensions become a two-field count: ${exql}`);
    ok(pipe(p, "sort")?.field === "count" && pipe(p, "sort")?.direction === "desc" && pipe(p, "head")?.n === 5,
      `…ordered by the count and cut to the N the analyst asked for: ${exql}`);
  }
  ok(pipe(tr("rare 5 user agents").p, "rare")?.field === "np.user_agent.original", "rare 5 user agents → the User-Agent header, not the user column, and no agents source");
  {
    const { exql, p } = tr("most common usernames last week");
    ok(pipe(p, "top")?.field === "user" && minutes(p) === 7 * 24 * 60, `most common usernames last week: ${exql}`);
  }
  {
    const { exql, p } = tr("which users had the most failed logins today");
    ok(virtualOf(p) === "auth" && has(p, "message", "fail") && pipe(p, "top")?.field === "user" && sameWindow(p, "today"),
      `a "which … most" question ranks the subject: ${exql}`);
  }
  {
    const { exql, p } = tr("powershell executions on srv-db-01");
    ok(virtualOf(p) === "powershell" && has(p, "_hostname", "srv-db-01"), `the process topic AND the host survive: ${exql}`);
  }
  {
    const { exql, p } = tr("event id 4625 on dc01 today");
    ok(has(p, "np.winlog.event_id", "4625") && has(p, "_hostname", "dc01"), `an event id and a plain-word host: ${exql}`);
  }
  ok(has(tr("Find high threat score events above 90").p, "threatScore", 90, ">"), "threat score above 90 → threatScore > 90");
  ok(has(tr("mimikatz").p, "message", "mimikatz"), "a tool name is a message filter");
  {
    const { exql, p } = tr("Find the event labeled AUDIT-B47-LIVE-STREAM in the current tenant only.");
    ok(has(p, "message", "AUDIT-B47-LIVE-STREAM") && virtualOf(p) === null, `a literal is evidence, not the audit topic its first word spells: ${exql}`);
  }
  {
    const { exql, p } = tr("Show me failed login attempts from external IPs");
    ok(virtualOf(p) === "auth" && has(p, "message", "fail"), `"IPs" is a plural, not an intrusion-prevention system: ${exql}`);
  }
  {
    const a = pipe(tr("unique source ips by user").p, "stats");
    ok(a?.fn === "distinct" && a?.fnField === "sourceIp" && JSON.stringify(a?.byFields) === '["user"]', "unique source ips by user → distinct(sourceIp) by user");
  }
  {
    const { exql, p } = tr("errors per hour over the last 2 days");
    ok(has(p, "level", "error") && pipe(p, "timechart")?.spanMinutes === 60 && minutes(p) === 2 * 24 * 60, `per hour → an hourly timechart: ${exql}`);
  }
  ok(has(tr("where did jdoe log in from").p, "user", "jdoe"), "\"did jdoe log in\" names the user");
  ok(has(tr("linux ssh failures").p, "message", "fail") && virtualOf(tr("linux ssh failures").p) === "ssh", "ssh failures → the ssh source narrowed to failures");
  ok(has(tr('find "Failed password" for jdoe').p, "message", "Failed password"), "a quoted phrase is matched exactly");
  ok(has(tr("logins for user jdoe from 10.0.0.5").p, "user", "jdoe") && (tr("logins for user jdoe from 10.0.0.5").p.filters ?? []).some((f) => String(f.value) === "10.0.0.5"), "a username and an IP both survive");
  // The page's shared controls.
  ok(tr("failed logins", { timeRange: "all" }).p.timeRange === undefined, "Time Range \"all\" injects no bound (L-102-01)");
  ok(/after 2026-07-01/.test(tr("failed logins", { startDate: "2026-07-01", endDate: "2026-07-02" }).exql), "custom dates become after/before");
  ok(has(tr("failed logins", { timeRange: "24h", logLevel: "warn" }).p, "level", "warn"), "the Level dropdown applies when the question names none");
  ok(minutes(tr("failed logins", { timeRange: "7d" }).p) === 7 * 24 * 60, "the Time Range dropdown applies when the question names none");
  ok(T.resolveNlField("processes") === "process_name" && T.resolveNlField("user agent") === "user_agent" && T.resolveNlField("hosts") === "host.name",
    "resolveNlField: plurals, multi-word spellings, engine columns");
  ok(T.resolveNlField("frobnications") === "frobnications", "an unresolvable phrase is passed through for the engine to refuse, never guessed");

  // ── Every field this translator can emit is one the ENGINE can group by ──
  //
  // The whole point of resolving a phrase through the engine's columns is lost
  // if the column it lands on cannot be grouped. Four of them could not:
  // `hostname`, `domain`, `country` and `tenant` are accepted in a `where`
  // filter (as text shortcuts over several columns, or as another source's
  // field) and none is a column a log row carries one value of, so the engine
  // answered one unlabelled bucket holding every matched row — for
  // "top 10 hosts with the most failed logins", "top 5 domains queried",
  // "which countries", "breakdown by tenant" and every spelling of them.
  //
  // Asserted against the engine's own check rather than a list copied here, so
  // a new phrase mapping cannot quietly point at an ungroupable column.
  {
    const ungroupable: string[] = [];
    for (const phrase of ["hosts", "host", "hostnames", "machines", "devices", "servers", "computers",
                          "systems", "boxes", "nodes", "domains", "fqdns", "sites", "websites",
                          "countries", "country", "geo", "locations", "nations", "tenants", "customers",
                          "orgs", "organizations", "users", "accounts", "logins", "processes",
                          "user agents", "destination ports", "source ports", "event ids", "categories",
                          "levels", "severities", "actions", "verdicts", "protocols", "log sources",
                          "techniques", "threat scores", "ips", "source ips", "destination ips"]) {
      const field = T.resolveNlField(phrase);
      const w = E.validateExQL(`last 7d | count by ${field}`).warnings
        .filter((x: string) => /^Cannot (?:group|dedup|read) /.test(x));
      if (w.length) ungroupable.push(`${phrase} → ${field}`);
    }
    ok(ungroupable.length === 0,
      `every phrase the translator resolves lands on a groupable field  [${ungroupable.join("; ") || "all groupable"}]`);
  }
  // …and the four say the same thing the engine's own warning recommends, so an
  // analyst who types the word and an analyst who gets corrected by the engine
  // are sent to the same column.
  {
    const { LOG_GROUPABLE_ALTERNATE } = await import("../server/exqlGroupKeyWarnings");
    const agree = (phrase: string, word: string) => T.resolveNlField(phrase) === LOG_GROUPABLE_ALTERNATE[word];
    ok(agree("hosts", "host") && agree("domains", "domain") && agree("countries", "country") && agree("tenants", "tenant"),
      `the translator and the engine's "group by X instead" name the same field  [${T.resolveNlField("hosts")}, ${T.resolveNlField("domains")}, ${T.resolveNlField("countries")}, ${T.resolveNlField("tenants")}]`);
  }

  // ── A phrase of pure noise is not a column ──
  //
  // resolveNlField ended with `if (words.length === 0) return "sourceIp"`, which
  // contradicted its own docstring: "by event count", "top 5 events" and
  // "events by day" grouped by the source IP, a column the analyst never named,
  // with no warning. Now the analyst's own words go to the engine, which
  // refuses them by name.
  ok(T.resolveNlField("event count") === "event_count", "an all-noise phrase keeps the analyst's words");
  ok(T.resolveNlField("by the") === "source", "…and a phrase of pure grammar falls back to the engine's own default");
  ok(!/sourceIp/.test(tr("show me events by day").exql) && !/sourceIp/.test(tr("count events by hour").exql),
    `"by day" / "by hour" never invent a source-IP grouping  [${tr("show me events by day").exql}]`);

  // ── "by <time unit>" is a bucket, not a field ──
  {
    for (const [nl, span] of [["show me events by day", 1440], ["count events by hour", 60],
                              ["events by week", 10080], ["events by month", 43200],
                              ["events per minute", 1]] as const) {
      const { exql, p } = tr(nl);
      ok(pipe(p, "timechart")?.spanMinutes === span && !pipe(p, "count") && !pipe(p, "stats"),
        `${JSON.stringify(nl)} → a ${span}-minute bucket and nothing else: ${exql}`);
    }
    const { exql, p } = tr("how many events per day last week");
    ok(pipe(p, "timechart")?.spanMinutes === 1440 && !pipe(p, "count"),
      `"how many … per day" is the chart, not a total AND a chart: ${exql}`);
  }
  ok(T.extractTimeToken("in the last 90 minutes").token === "last 90m" && T.extractTimeToken("over the past two weeks").token === "last 2w", "time tokens use the engine's units");
  {
    const { exql, p } = tr("errors between 2026-07-01 and 2026-07-02");
    ok(p.timeRange?.start?.toISOString().startsWith("2026-07-01") && p.timeRange?.end?.toISOString().startsWith("2026-07-02") && has(p, "level", "error"),
      `"between <date> and <date>" is the engine's between: ${exql}`);
  }
  {
    const { exql, p } = tr("failed logins since 2026-07-01 until 2026-07-02");
    ok(p.timeRange?.start?.toISOString().startsWith("2026-07-01") && p.timeRange?.end?.toISOString().startsWith("2026-07-02") && virtualOf(p) === "auth",
      `"since <date> until <date>" becomes after/before: ${exql}`);
  }
  ok(has(tr("jdoe's logins yesterday").p, "user", "jdoe"), "a possessive names the account (jdoe's logins)");
  ok(!(tr("today's errors").p.filters ?? []).some((f) => f.field === "user"), "…but today's is grammar, not an account");
  ok(T.rebaseTimeWindow("auth last 24h | top 10 user", "last 7d") === "auth last 7d | top 10 user", "rebaseTimeWindow replaces a model's relative window before the pipe");
  ok(T.rebaseTimeWindow("auth yesterday", "last 7d") === "auth last 7d", "…and a named one");
  ok(T.rebaseTimeWindow("auth after 2026-07-01 last 24h", "last 7d") === "auth after 2026-07-01 last 7d", "…but leaves an explicit bound alone");

  // ───────────────────────────────────────────────────────────────────────
  console.log("\n=== 3. every topic lead word is a source the engine recognises ===");
  {
    const bad: string[] = [];
    for (const rule of T.NL_TOPIC_RULES) {
      const p = parse(`${rule.lead} last 1h`);
      const recognised = rule.lead.startsWith("blade:") || (p.source && p.source !== "logs") || virtualOf(p) !== null;
      if (!recognised) bad.push(rule.lead);
    }
    ok(bad.length === 0, `all ${T.NL_TOPIC_RULES.length} lead words resolve to an engine source${bad.length ? ` — not: ${bad.join(", ")}` : ""}`);
    const code = read("server/nlHeuristicTranslator.ts").split("\n").filter((l) => !/^\s*(?:\/\/|\*|\/\*)/.test(l)).join("\n");
    ok(!/category=/.test(code), "the translator never emits an exact category= guess");
    const catsFromParsers = read("server/parsers/pack01-cef.ts");
    ok(catsFromParsers.length > 0, "(parser vocabulary is the ground truth the virtual sources were built over)");
  }

  // ───────────────────────────────────────────────────────────────────────
  console.log("\n=== 4. generateExQL: why it fell back, a null tenant, the grounded prompt ===");
  {
    const provider = aiModelProvider as unknown as { chat: (...a: unknown[]) => Promise<unknown> };
    const original = provider.chat;
    let systemPrompt = "";
    const answers: Array<string | null | (() => never)> = [];
    // Each scenario states exactly the completions it expects to consume; a
    // scenario that consumes fewer must not leak the rest into the next one.
    const script = (...a: Array<string | null | (() => never)>): void => { answers.length = 0; answers.push(...a); };
    provider.chat = async (messages: unknown): Promise<unknown> => {
      const ms = messages as Array<{ role: string; content: string }>;
      systemPrompt = ms.find((m) => m.role === "system")?.content ?? "";
      if (answers.length === 0) throw new Error("mock: no scripted completion left");
      const next = answers.shift();
      if (typeof next === "function") next();
      return next === null ? null : { content: next ?? "", modelUsed: "mock" };
    };
    try {
      let diag: { fallbackReason?: string } = {};
      // An answer that keeps "fail": the model's answers are checked against the question now (server/nlFacts.ts).
      script("auth message:fail last 24h | top 10 user");
      const g = await G.generateExQL("which users fail auth the most", null, undefined, diag);
      ok(g?.origin === "ai" && g.exql === "auth message:fail last 24h | top 10 user" && diag.fallbackReason === undefined,
        "a null tenant (superadmin aggregate view) is translated by the platform model");
      ok(/process_name/.test(systemPrompt) && /dest_port/.test(systemPrompt) && /event_id/.test(systemPrompt) && /dns_query/.test(systemPrompt),
        "the prompt names the ExNorm fields");
      ok(/source\.ip, process\.name/.test(systemPrompt), "…and says canonical ECS names work too");
      ok(/last 15m/.test(systemPrompt) && /last 2w/.test(systemPrompt) && /this month/.test(systemPrompt), "the prompt's time grammar includes minutes, weeks and this month");
      ok(/url:/.test(systemPrompt) && /status:/.test(systemPrompt), "the shortcut list is no longer cut at 34 entries");
      ok(/count by target_user/.test(systemPrompt) && /top 10 dest_port/.test(systemPrompt) && /dns_query=evil\.com/.test(systemPrompt),
        "the prompt shows worked examples on normalized fields");
      {
        // Every prompt example must be a query the engine accepts, or the model learns a lie.
        const bad = systemPrompt.split("\n").filter((l) => l && !l.startsWith("#") && /\blast \d+[mhdw]\b|\byesterday\b|\btoday\b|\bthis week\b/.test(l) && /^[a-z("]/.test(l) && !/^(?:ExQL|The|Sources|Pipe|Operators|Aggregation|Field|Normalized|Time|Guidance|Rules|Examples|Learned)/.test(l))
          .filter((l) => !E.validateExQL(l).valid);
        ok(bad.length === 0, `every example line in the prompt validates${bad.length ? ` — not: ${bad.slice(0, 3).join(" | ")}` : ""}`);
      }

      diag = {};
      script("| frobnicate nothing", "| frobnicate still nothing");
      ok((await G.generateExQL("show me things", null, undefined, diag)) === null && diag.fallbackReason === "model-rejected",
        "invalid after one correction → model-rejected");

      diag = {};
      script("logs level=error last 24h", "logs level=error last 24h");
      ok((await G.generateExQL("errors from 203.0.113.9", null, undefined, diag)) === null && diag.fallbackReason === "model-rejected",
        "a query that dropped the analyst's IP → model-rejected");

      diag = {};
      script(() => { throw new Error("No AI model available"); });
      ok((await G.generateExQL("anything", null, undefined, diag)) === null && diag.fallbackReason === "model-unavailable",
        "the provider throwing (no model) → model-unavailable");

      diag = {};
      script(null);
      ok((await G.generateExQL("anything", null, undefined, diag)) === null && diag.fallbackReason === "model-unavailable",
        "a null completion (over budget) → model-unavailable");

      diag = {};
      script("");
      ok((await G.generateExQL("anything", null, undefined, diag)) === null && diag.fallbackReason === "model-unavailable",
        "an empty completion → model-unavailable");

      diag = {};
      script("| frobnicate", "firewall action=block last 1h");
      const c = await G.generateExQL("blocked traffic", null, undefined, diag);
      ok(c?.corrected === true && c.exql === "firewall action=block last 1h" && diag.fallbackReason === undefined, "self-correction still works and reports no fallback");
    } finally {
      provider.chat = original;
    }
  }

  // ───────────────────────────────────────────────────────────────────────
  console.log("\n=== 5. the route, the page and the docs carry the contract ===");
  {
    const routes = read("server/routes.ts");
    ok(/import \{ translateNaturalLanguageToExQL[^}]*\} from "\.\/nlHeuristicTranslator"/.test(routes) && !/function translateNaturalLanguageToExQL\(/.test(routes),
      "routes.ts imports the translator from its module and no longer defines one");
    // EXSIEM-106-008: the end anchor used to be `function
    // validateExplicitSearchBounds`, which moved to
    // server/routes/searchWindowContract.ts — and indexOf returning -1 does not
    // fail, it makes slice() run to one character before the end of the source,
    // so every pin below would have kept passing against the WHOLE file. That is
    // the exact "assertion scoped file-wide" shape CLAUDE.md names, so the
    // anchors are asserted found before anything is asserted about the slice.
    const _performAt = routes.indexOf("async function performAiLogSearch");
    const _performEnd = routes.indexOf("function buildThreatAnalysis(result: any)");
    ok(_performAt > 0 && _performEnd > _performAt,
      `performAiLogSearch's body was located before anything is pinned in it  [${_performAt}..${_performEnd}]`);
    const perform = routes.slice(_performAt, _performEnd);
    ok(/generateExQL\(query, tenantId, filters\.userId, aiDiag(?:, filters)?\)/.test(perform) && !/aiAllowed && tenantId\)/.test(perform),
      "the model is consulted for a null tenant too — the guard that skipped it is gone");
    ok(/recordSuccessfulGeneration\(query, aiGenerated\.exql,/.test(perform) && !/recordSuccessfulGeneration\(query, exqlQuery,/.test(perform),
      "the learned cache records the model's own query, not the executed one with injected filters and bounds");
    ok(/aiFallbackReason,/.test(perform) && /"deterministic-mode"/.test(perform), "the response says why the model was not used, including the Search tab's own mode");
    ok(/rebaseTimeWindow\(exqlQuery,/.test(perform) && /!extractTimeToken\(query\)\.token/.test(perform) && /filters\.timeRange !== "all"/.test(perform.slice(perform.indexOf("rebaseTimeWindow") - 400, perform.indexOf("rebaseTimeWindow"))),
      "the Time Range dropdown replaces a model-invented window when the question names no time (never an explicit one, never the all sentinel)");
    // The selector moved to server/lib/searchRateBudget.ts (2026-10-22).
    const limiter = read("server/lib/searchRateBudget.ts");
    ok(/deps\.looksLikeExQL\(query\) \|\| deterministic/.test(limiter) && /executionMode === "deterministic"/.test(limiter),
      "Search-tab prose is metered on the structured budget, not the AI one");
    const apiDoc = read("docs/API.md");
    ok(/modelInvoked/.test(apiDoc) && !/no model invoked/.test(apiDoc), "the API reference no longer claims the older search route invokes no model");
    const page = read("client/src/pages/log-search.tsx");
    ok(/aiFallbackReason === "model-rejected"/.test(page) && /aiFallbackReason === "deterministic-mode"/.test(page) && /AI model unavailable — used keyword search/.test(page),
      "the page shows a different sentence for rejected, deterministic and unavailable");
    const gen = read("server/exqlGenerator.ts");
    ok(/tenantId: string \| null \| undefined/.test(gen) && /diag\?: ExqlGenDiagnostics/.test(gen), "generateExQL accepts a null tenant and a diagnostics out-param");
    ok(/EXNORM_FIELDS\.map\(\(f\) => f\.short\)/.test(gen), "the prompt is built from the ExNorm model, not a copy of it");
    ok(/const PROSE_MARKERS/.test(gen) && /function remainderIsStructured/.test(gen), "the classifier has the prose markers and the source-remainder check");
    const readme = read("README.md");
    ok(/built-in translator/.test(readme) && /model-rejected|its query was rejected/.test(readme), "README explains the built-in translator and the rejected-model case");
    const ref = read("docs/EXQL_REFERENCE.md");
    ok(/nlHeuristicTranslator/.test(ref) && /aiFallbackReason/.test(ref), "the ExQL reference documents the translator module and the fallback reason");
    const api = read("docs/API.md");
    ok(/executionMode/.test(api) && /aiFallbackReason/.test(api), "the API reference documents executionMode and aiFallbackReason");
    const guide = read("docs/LOG_INGESTION_GUIDE.md");
    ok(/executionMode/.test(guide) && !/"aiModel": "gpt-4"/.test(guide), "the ingestion guide shows the real request body, not an invented one");
    const ci = read(".github/workflows/ci.yml");
    ok(/npx tsx tests\/nl-search-heuristic\.test\.ts/.test(ci), "this gate runs in CI");
  }

  console.log(`\n${failed ? "❌" : "✅"} nl-search-heuristic: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });
