/**
 * The parsed fields of an event reach the analyst's screen.
 *
 * WHAT THIS REPRODUCES. server/logNormalizer.ts builds a full ECS document for
 * every ingested event — process and parent, file and process hashes, the DNS
 * question, HTTP method and status, winlog event_id and logon_type, cloud
 * account, host OS, source geo, the MITRE tactic and technique — stores it in
 * `security_logs.normalized_payload`, and the search API returns it on every
 * row. The client's `LogEntry` type has declared `normalizedPayload` all along.
 *
 * Nothing rendered it. The row card had a hard-coded four-cell grid (source,
 * source IP, destination IP, user) and the detail dialog showed six fields. So
 * the parsers' entire output was fetched over the wire and dropped, and an
 * analyst who needed the process that opened a connection read it out of the
 * raw line by eye — on a screen that already had it as a field.
 *
 * THE GROUND TRUTH HERE IS THE NORMALIZER ITSELF. Section 1 does not assert
 * against a hand-written fixture: it runs the real `normalizeParsedLine` over a
 * parsed line and collects fields from what that produced, so a change to what
 * the product extracts shows up here rather than in a fixture nobody updates.
 *
 * Section 3 is the one that keeps the pivots honest: every ECS family the
 * client offers as a clickable filter is checked against the SERVER's
 * ECS_DOTTED_FIELD_FAMILIES, which is what decides whether `where process.name
 * = …` reaches the JSONB column. A pivot for a family the engine does not route
 * is a button that produces an error.
 *
 * DB-free. Run: npx tsx tests/log-field-table.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";
import {
  collectLogFields, pivotFragment, labelFor,
  MAX_FIELDS, MAX_VALUE_CHARS, ECS_FAMILIES_OFFERED_AS_PIVOTS,
} from "../client/src/lib/logFields";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { normalizeParsedLine } = await import("../server/logNormalizer");
  const { ECS_DOTTED_FIELD_FAMILIES } = await import("../server/dataFieldCatalog");

  console.log("\n=== 1. what the real normalizer extracts is what the analyst sees ===");
  {
    // A Windows failed-logon, through the product's own hot-path normalizer.
    const np = normalizeParsedLine({
      sourceIp: "192.0.2.45", destinationIp: "10.0.0.7", port: 3389,
      protocol: "tcp", action: "login_failed", user: "svc_backup", hostname: "dc-01",
      fields: {
        eventId: 4625, logonType: 3,
        processName: "powershell.exe", commandLine: "powershell -enc SQBFAFgA",
        sha256: "b".repeat(64),
      },
    }, undefined, "an authentication failure");
    ok(np && Object.keys(np).length > 0, "the normalizer produced an ECS tree for a parsed line");

    const { fields, omitted } = collectLogFields({
      user: "svc_backup", sourceIp: "192.0.2.45", destinationIp: "10.0.0.7",
      port: 3389, protocol: "tcp", action: "login_failed",
      normalizedPayload: np as Record<string, unknown>,
    });
    const by = (k: string) => fields.find((f) => f.key === k);

    ok(by("process.name")?.value === "powershell.exe",
      `the process that ran is a field  [${by("process.name")?.value ?? "MISSING"}]`);
    ok(by("process.command_line")?.value === "powershell -enc SQBFAFgA",
      "…with its command line, which is the whole finding in an encoded-payload logon");
    ok(by("winlog.event_id")?.value === "4625", "the Windows event id");
    ok(by("winlog.logon_type_name")?.value === "Network",
      `…and the logon type by NAME, not just the number an analyst has to look up  [${by("winlog.logon_type_name")?.value ?? "MISSING"}]`);
    // EXSIEM-106-004: a BARE `sha256` is unscoped evidence, so it shows as
    // file.hash.sha256 even here, beside a process name and a command line —
    // this record does not say whose hash it is, and the field table should not
    // either. A record that means the image's hash says `process.hash.sha256`
    // or `image_sha256`; tests/exnorm-model.test.ts pins both directions.
    ok(by("file.hash.sha256")?.value === "b".repeat(64),
      `the hash, ready to paste into a reputation lookup  [${by("file.hash.sha256")?.value ?? "MISSING"}]`);
    ok(by("process.hash.sha256") === undefined,
      `…and it is not also claimed as the process image's  [${by("process.hash.sha256")?.value ?? "absent"}]`);
    ok(by("host.name")?.value === "dc-01", "the host the event happened on");
    ok(omitted === 0, "…and nothing was dropped by the cap on an event this size");

    // The four the row card used to hard-code are still there, first.
    ok(fields.slice(0, 6).some((f) => f.key === "user" && f.value === "svc_backup"),
      "the typed columns lead — they are what the query filtered on");
    ok(fields.filter((f) => f.origin === "ecs").length >= 8,
      `…and the ECS tree adds the rest  [${fields.filter((f) => f.origin === "ecs").length} fields]`);
  }

  console.log("\n=== 2. an absent field is unknown, never a blank ===");
  {
    // A `table`/`fields` projection legitimately strips columns. Rendering
    // those as empty cells is the defect the level badge already guards.
    const { fields } = collectLogFields({ user: "", sourceIp: "   ", normalizedPayload: {} });
    ok(fields.length === 0, "empty string and whitespace are absence, not values");

    const nested = collectLogFields({
      normalizedPayload: { process: { name: "sshd", pid: null, executable: "" }, file: {}, dns: { answers: [] } },
    }).fields;
    ok(nested.length === 1 && nested[0].key === "process.name",
      `a null leaf, an empty string, an empty object and an empty array are all omitted  [${nested.map((f) => f.key).join(", ")}]`);

    ok(collectLogFields(null).fields.length === 0 && collectLogFields(undefined as any).omitted === 0,
      "no log is no fields, not a crash");
    ok(collectLogFields({ normalizedPayload: "not an object" as any }).fields.length === 0,
      "a normalizedPayload that is not an object is ignored rather than walked");
  }

  console.log("\n=== 3. a pivot only exists where the engine can actually filter ===");
  {
    const unroutable = ECS_FAMILIES_OFFERED_AS_PIVOTS.filter((f) => !ECS_DOTTED_FIELD_FAMILIES.has(f));
    ok(unroutable.length === 0,
      `every family the client offers as a filter is routed by the ExQL engine${unroutable.length ? `: ${unroutable.join(", ")} are NOT` : ""}`);
    ok(ECS_FAMILIES_OFFERED_AS_PIVOTS.length >= 25,
      `…and it is not a token list of two  [${ECS_FAMILIES_OFFERED_AS_PIVOTS.length} families]`);

    const { fields } = collectLogFields({
      sourceIp: "192.0.2.45",
      normalizedPayload: { process: { name: "powershell.exe" }, made_up_family: { x: "y" } },
    });
    const proc = fields.find((f) => f.key === "process.name")!;
    ok(pivotFragment(proc) === 'process.name = "powershell.exe"',
      `a routed field produces a real ExQL fragment  [${pivotFragment(proc)}]`);
    ok(pivotFragment(fields.find((f) => f.key === "sourceIp")!) === 'sourceIp = "192.0.2.45"',
      "…and a typed column filters on its column name");

    const alien = fields.find((f) => f.key === "made_up_family.x");
    ok(alien !== undefined && alien.exql === undefined && pivotFragment(alien!) === null,
      "a family the engine does NOT route still renders — as text, not as a button that would error");

    const quoted = collectLogFields({ normalizedPayload: { process: { name: 'say "hi"' } } }).fields[0];
    ok(pivotFragment(quoted) === 'process.name = "say \\"hi\\""',
      `a value containing a quote is escaped, not left to break the query  [${pivotFragment(quoted)}]`);
  }

  console.log("\n=== 4. a disagreement is evidence, not a duplicate ===");
  {
    const agree = collectLogFields({ sourceIp: "192.0.2.45", normalizedPayload: { source: { ip: "192.0.2.45" } } }).fields;
    ok(agree.length === 1 && agree[0].origin === "column",
      `source.ip is deduped against the column while the two AGREE  [${agree.map((f) => f.key).join(", ")}]`);

    const differ = collectLogFields({ sourceIp: "192.0.2.45", normalizedPayload: { source: { ip: "10.9.9.9" } } }).fields;
    ok(differ.length === 2 && differ.some((f) => f.key === "sourceIp") && differ.some((f) => f.key === "source.ip"),
      "…and BOTH are listed when they differ — which one is right is the analyst's call, and hiding one makes it unaskable");
  }

  console.log("\n=== 5. bounded, ordered, and honest about what it cut ===");
  {
    const wide: Record<string, unknown> = {};
    for (let i = 0; i < 120; i++) wide[`k${i}`] = `v${i}`;
    const big = collectLogFields({ normalizedPayload: { labels: wide } });
    ok(big.fields.length === MAX_FIELDS, `the list is capped at ${MAX_FIELDS}  [${big.fields.length}]`);
    ok(big.omitted === 120 - MAX_FIELDS,
      `…and says how many it dropped rather than ending quietly  [${big.omitted}]`);

    const long = "x".repeat(MAX_VALUE_CHARS + 50);
    const cut = collectLogFields({ normalizedPayload: { process: { command_line: long } } }).fields[0];
    ok(cut.truncated === true && cut.value.length === MAX_VALUE_CHARS + 1,
      `an oversized value is cut and marked  [${cut.value.length} chars, truncated=${cut.truncated}]`);
    ok(pivotFragment(cut) === null,
      "…and a cut value offers NO pivot, because filtering on half a command line silently returns nothing");

    // Reading order: who and where before the platform bookkeeping.
    const ordered = collectLogFields({
      normalizedPayload: {
        labels: { residual: "1" }, winlog: { channel: "Security" },
        user: { name: "a" }, process: { name: "p" }, threat: { framework: "MITRE ATT&CK" },
      },
    }).fields.map((f) => f.key);
    ok(ordered.indexOf("user.name") < ordered.indexOf("process.name")
       && ordered.indexOf("process.name") < ordered.indexOf("threat.framework")
       && ordered.indexOf("threat.framework") < ordered.indexOf("winlog.channel")
       && ordered.indexOf("winlog.channel") < ordered.indexOf("labels.residual"),
      `who → what → whether it is known-bad → platform bookkeeping  [${ordered.join(" ")}]`);

    const arr = collectLogFields({ normalizedPayload: { host: { ip: ["10.0.0.1", "10.0.0.2"] }, related: { user: ["a", "b", "c", "d", "e", "f", "g"] } } }).fields;
    ok(arr.find((f) => f.key === "host.ip")?.value === "10.0.0.1, 10.0.0.2",
      "an array of scalars collapses to one readable field");
    ok(/\(\+2 more\)$/.test(arr.find((f) => f.key === "related.user")?.value ?? ""),
      `…and a long one says how many it did not list  [${arr.find((f) => f.key === "related.user")?.value}]`);

    ok(labelFor("process.command_line") === "Process Command Line", "a dotted path reads as a label");
    ok(labelFor("source.ip") === "Source IP" && labelFor("file.hash.sha256") === "File Hash SHA256",
      `…with the acronyms an analyst expects  [${labelFor("file.hash.sha256")}]`);
  }

  console.log("\n=== 6. the page renders it, on the row and in the dialog ===");
  {
    const page = stripComments(read("client/src/pages/log-search.tsx"));
    ok(/<LogFieldTable log=\{log\} onPivot=\{onPivot\} \/>/.test(page),
      "every result row renders the parsed field table");
    ok(/<LogFieldTable log=\{selectedLog\} onPivot=\{refineSearch\}/.test(page),
      "…and so does the detail dialog");
    ok(!/<span className="font-medium">Source IP:<\/span> \{log\.sourceIp\}/.test(page),
      "the hard-coded four-cell grid is GONE, not sitting beside the table repeating four of its rows");

    // One refine path. Three call sites that each rebuild the query is how one
    // of them ends up rewriting the box without re-running the search.
    ok((page.match(/const refineSearch = useCallback/g) ?? []).length === 1
       && /onRefine=\{refineSearch\}/.test(page) && /onPivot=\{refineSearch\}/.test(page),
      "the facet panel, the rows and the dialog all narrow through ONE handler");
    ok(/setIsLogDetailOpen\(false\);/.test(page.slice(page.indexOf("const refineSearch"), page.indexOf("const refineSearch") + 600)),
      "…which closes the dialog when the pivot came from inside it");

    // Every row gets this handler, and LogResultsList is memoized precisely so
    // that typing does not re-reconcile 200 heavy cards. A `searchQuery` dep
    // would hand each card a new onPivot per keystroke and undo that.
    // 2000 chars, not 800: refineSearch grew its unbounded-custom-range guard
    // and the ran-query pivot (tests/log-search-narrows-what-ran.test.ts), and
    // the dependency list this reads sits at its end.
    const deps = page.slice(page.indexOf("const refineSearch"), page.indexOf("const refineSearch") + 2000);
    ok(/\}, \[searchMutation\.mutate, toast\]\);/.test(deps) && !/searchQuery[,\]]/.test(deps),
      "the pivot handler reads the query text from a ref, so its identity survives a keystroke and the row memo still means something");

    // V75-EXQL-003 one layer down: the dialog kept the defaulting the row card
    // dropped, because the original pin named the `log.` spelling only.
    ok(!/\.level \|\| ['"]info['"]\)/.test(page),
      "NO receiver defaults a missing level to INFO any more — not `log.`, not `selectedLog.`");

    const table = stripComments(read("client/src/components/LogFieldTable.tsx"));
    ok(/fields\.length === 0\) return null/.test(table),
      "an event with no parsed fields renders nothing rather than an empty heading");
    ok(/omitted > 0 &&/.test(table), "the count says when the cap dropped fields");
    ok(/copyText\(field\.value\)/.test(table), "each value can be copied through the clipboard helper");
    ok(/e\.stopPropagation\(\)/.test(table),
      "clicks inside the table do not also open the row's detail dialog");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} log-field-table: ${passed} passed, ${failed} failed`);
  if (failures.length) for (const f of failures) console.log(`   - ${f}`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
