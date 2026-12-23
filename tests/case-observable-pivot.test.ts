/**
 * A case must be able to search for what it is about, in one click.
 *
 * WHAT THIS REPRODUCES. ExSIEM ships Log Search, ExQL, saved searches, a hunt
 * workbench and federated search — and until this shipped, the ⌘K palette was
 * the ONLY thing in the entire product that could put a value into any of them.
 * Grepping the client for the one contract Log Search reads found two files:
 *
 *     client/src/components/GlobalSearch.tsx     the palette
 *     client/src/pages/log-search.tsx            the page reading its own ?q=
 *
 * Not the case page. Not the offense page. Not an alert. So the first question
 * asked about every case — "what else did this address do?" — cost five
 * interactions: select the value, copy it, open the palette, paste, enter. For
 * a product whose own scoreboard measures analysts on mean-time-to-acknowledge,
 * that is the UI charging them for its own omission.
 *
 * THE PART THAT IS EASY TO GET WRONG is not the link, it is the extraction. A
 * chip that turns out to be a version number or a filename sends an analyst to
 * an empty result set, and two of those teach them the whole row is noise. So
 * most of this gate is false positives:
 *
 *   · `2.1341.0` is this product's own version string and appears in case text.
 *   · `999.1.1.1` satisfies the palette's own `\d{1,3}` octet pattern.
 *   · `evil.exe`, `invoice.pdf`, `dump.zip` all satisfy the domain shape, and
 *     security writing is made of them.
 *
 * DB-free. Run: npx tsx tests/case-observable-pivot.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";
import {
  extractObservables,
  extractObservablesFrom,
  logSearchHref,
  exqlHref,
  MAX_OBSERVABLES,
} from "../client/src/lib/observables";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const values = (text: string) => extractObservables(text).map((o) => o.value);
const kinds = (text: string) => extractObservables(text).map((o) => o.kind);

console.log("\n=== 1. it finds what an analyst would have copied by hand ===");
{
  const t = "SSH brute force from 192.0.2.45 against FIN-03, dropping payload "
    + "d41d8cd98f00b204e9800998ecf8427e and beaconing to c2.badguy.example";
  ok(values(t).includes("192.0.2.45"), "the source address");
  ok(values(t).includes("d41d8cd98f00b204e9800998ecf8427e"), "the MD5");
  ok(values(t).includes("c2.badguy.example"), "the callback domain");
  ok(kinds(t).includes("ip") && kinds(t).includes("hash") && kinds(t).includes("domain"),
    "…each carrying the kind, so the chip can say what it is");

  ok(values("sha1 da39a3ee5e6b4b0d3255bfef95601890afd80709 seen").includes("da39a3ee5e6b4b0d3255bfef95601890afd80709"),
    "a 40-character SHA-1");
  const sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
  const found256 = values(`hash ${sha256}`);
  ok(found256.includes(sha256), "a 64-character SHA-256");
  ok(found256.length === 1,
    `…as ONE hash, not also the shorter runs inside it  [${found256.length} match(es)]`);

  ok(values("Exploit for CVE-2024-3094 in the wild").includes("CVE-2024-3094"), "a CVE");
  ok(values("Phish from attacker@evil-corp.example").includes("attacker@evil-corp.example"),
    "a sender address");
  ok(!values("Phish from attacker@evil-corp.example").includes("evil-corp.example"),
    "…and NOT its domain a second time — the address is the more specific fact");
}

console.log("\n=== 2. the false positives that would make the row noise ===");
{
  // Every one of these appears in real ExSIEM case and offense text.
  ok(values("Upgraded to ExSIEM 2.1341.0 before the incident").length === 0,
    `this product's own version string is not an address  [${values("ExSIEM 2.1341.0")}]`);
  ok(!values("blocked 999.1.1.1 at the edge").includes("999.1.1.1"),
    "an out-of-range octet is not an address — the palette's own \\d{1,3} pattern would have taken it");
  ok(values("dropped 256.1.1.1 and 1.2.3.256").length === 0,
    "…at either end of the quad");
  ok(values("quarantined evil.exe").length === 0, "evil.exe is a file, not a host");
  for (const f of ["invoice.pdf", "dump.zip", "payload.dll", "notes.txt", "export.csv", "run.ps1"]) {
    ok(values(`analyst attached ${f}`).length === 0, `…and so is ${f}`);
  }
  ok(values("see attachment.docx and mail.corp.example").includes("mail.corp.example"),
    "…while a real host in the same sentence still comes through");
  ok(values("see attachment.docx and mail.corp.example").length === 1,
    "…and only it");
}

console.log("\n=== 3. it is stable, deduplicated and bounded ===");
{
  const t = "10.0.0.5 talked to 10.0.0.5 and to 10.0.0.6";
  ok(values(t).length === 2, `a repeated address is one chip  [${values(t).join(", ")}]`);
  ok(values("CVE-2024-3094 and cve-2024-3094").length === 1,
    "…and case is not a difference for a CVE");

  const many = Array.from({ length: 60 }, (_, i) => `10.0.0.${i + 1}`).join(" ");
  ok(extractObservables(many).length === MAX_OBSERVABLES,
    `a storm of addresses is capped at ${MAX_OBSERVABLES}, not rendered as a wall  [${extractObservables(many).length}]`);

  ok(extractObservables(null).length === 0 && extractObservables("").length === 0,
    "no text is no observables, not a crash");

  // The case page feeds title, description and every evidence field.
  const multi = extractObservablesFrom("case 1.1.1.1", null, "evidence 2.2.2.2", undefined);
  ok(multi.length === 2 && multi[0].value === "1.1.1.1",
    "several sources combine, and the case's own words lead");
}

console.log("\n=== 4. a chip goes where the search page is actually listening ===");
{
  // The contract, read from log-search.tsx rather than assumed: it parses ?q=.
  const lsCode = stripComments(read("client/src/pages/log-search.tsx"));
  ok(/decodeQueueState\(searchString, LOG_SEARCH_SPEC\)/.test(lsCode) && /const q = view\.q\.trim\(\);/.test(lsCode),
    "log-search reads its query from the `q` parameter");
  ok(logSearchHref("192.0.2.45") === "/log-search?q=192.0.2.45",
    `…and that is the parameter a chip sets  [${logSearchHref("192.0.2.45")}]`);
  ok(logSearchHref("a b&c=d") === "/log-search?q=a%20b%26c%3Dd",
    `a value with separators in it is encoded, not injected  [${logSearchHref("a b&c=d")}]`);
  ok(exqlHref("192.0.2.45") === "/exql?q=192.0.2.45",
    "…and the secondary action hands the same value to ExQL");

  // The palette builds the same two links; if it moves, this moves with it.
  const paletteCode = stripComments(read("client/src/components/GlobalSearch.tsx"));
  ok(paletteCode.includes("`/log-search?q=${encoded}`") && paletteCode.includes("`/exql?q=${encoded}`"),
    "the palette targets those same two routes, so the case page and ⌘K agree");
}

console.log("\n=== 5. the pages actually carry it ===");
{
  // The defect was an ABSENCE, so the gate has to assert presence at the call
  // site — a helper nothing renders is the same non-feature it replaced.
  const caseCode = stripComments(read("client/src/pages/case-detail.tsx"));
  ok(/<ObservablePivots\b/.test(caseCode), "the case page renders the pivots");
  ok(/caseData\.title/.test(caseCode) && /caseData\.description/.test(caseCode)
     && /caseData\.evidence/.test(caseCode),
    "…fed from the case's title, description AND its evidence");

  const offenseCode = stripComments(read("client/src/pages/offense-detail.tsx"));
  ok(/<ObservablePivots\b/.test(offenseCode), "the offense page renders them too");

  const comp = stripComments(read("client/src/components/ObservablePivots.tsx"));
  ok(/logSearchHref\(o\.value, caseId, span\)/.test(comp), "a chip click navigates to the log search, carrying the case it came from");
  ok(/exqlHref\(o\.value\)/.test(comp), "…and the second button to ExQL");
  ok(/observables\.length === 0\) return null/.test(comp),
    "a record with nothing to pivot on renders NOTHING, not an empty card");
  ok(/aria-label=\{`Search the logs for \$\{o\.label\} \$\{o\.value\}`\}/.test(comp),
    "each chip says what it will do, for a screen reader as well as a tooltip");
}

console.log("\n=== 6. the triage loop closes without leaving the case ===");
{
  // Before this, working a case ENDED at the case: no way to reach the next one
  // except a trip back to /cases and another click. The queue understood
  // t/j/k/a; the case understood nothing, so the loop was
  // take → work → resolve → navigate → click → take.
  const caseCode = stripComments(read("client/src/pages/case-detail.tsx"));
  ok(/apiJson\("\/api\/cases\/take-next", "POST"\)/.test(caseCode),
    "the case page can take the next case itself");
  ok(/setLocation\(`\/cases\/\$\{data\.taken\.id\}`\)/.test(caseCode),
    "…and REPLACES itself with it, so the loop never passes through the queue");
  ok(/window\.addEventListener\("keydown"/.test(caseCode),
    "the case binds keys at all");

  // The letters that mean the same thing on both screens. An analyst learning
  // two alphabets for one workflow is the thing this avoids.
  const queueCode = stripComments(read("client/src/pages/cases.tsx"));
  for (const [key, why] of [["t", "take next"], ["a", "assign to me"], ["?", "the shortcut list"]] as const) {
    const inCase = new RegExp(`case "\\${key}"`).test(caseCode) || new RegExp(`case "${key}"`).test(caseCode);
    const inQueue = new RegExp(`case "\\${key}"`).test(queueCode) || new RegExp(`case "${key}"`).test(queueCode);
    ok(inCase && inQueue, `\`${key}\` means ${why} on BOTH the queue and the case`);
  }

  // `r` opens the disposition dialog rather than writing the status blind: a
  // resolution with no recorded conclusion is how a case ends up settled and
  // unexplainable.
  ok(/case "r":[\s\S]{0,400}?setResolveOpen\(true\)/.test(caseCode),
    "`r` opens the resolve dialog, so a resolution still carries its disposition");
  ok(!/case "r":[\s\S]{0,200}?status: "resolved"/.test(caseCode),
    "…and never writes `resolved` straight past it");

  // Typing must not trigger any of this — the page has a comment box and a
  // resolution note.
  ok(/tag === "input" \|\| tag === "textarea"/.test(caseCode),
    "keys are ignored while a field has focus");
  // The Tune dialog joined the guard in "dialogs silence page shortcuts".
  ok(/if \(addEvidenceOpen \|\| runPlaybookOpen \|\| resolveOpen \|\| shortcutsOpen \|\| tuneOpen\) return;/.test(caseCode),
    "…and while any of this page's dialogs is open");

  // Mouse parity: a key nobody can see is a key nobody presses.
  ok(/data-testid="button-take-next"/.test(caseCode),
    "take-next is a button too, not only a keystroke");
  ok(/shortcut: t/.test(caseCode), "…and that button names the key");

  // `s` reuses the SAME extraction the panel renders, so the key and the panel
  // cannot disagree about what the case is about.
  ok(/extractObservablesFrom\(/.test(caseCode) && /logSearchHref\(firstObservable\.value, caseData\.id\)/.test(caseCode),
    "`s` searches the same first observable the panel shows");

  // One dialog, two key maps — the queue's copy was deleted, not duplicated.
  const dlg = stripComments(read("client/src/components/ShortcutsDialog.tsx"));
  ok(/shortcuts\.map/.test(dlg), "the shortcuts dialog renders whatever map it is given");
  ok(!/function ShortcutsDialog/.test(queueCode),
    "…and the queue no longer carries its own copy of it");
  ok(/shortcuts=\{SHORTCUTS\}/.test(queueCode) && /shortcuts=\{CASE_SHORTCUTS\}/.test(caseCode),
    "…both screens pass their own map into the shared one");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} case-observable-pivot: ${passed} passed, ${failed} failed`);
if (failures.length) for (const f of failures) console.log(`   - ${f}`);
process.exit(failed > 0 ? 1 : 0);
