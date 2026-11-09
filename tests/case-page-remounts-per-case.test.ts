/**
 * Opening a different case (or offense) is a new page, not the old one re-pointed.
 *
 * WHAT WAS WRONG. client/src/App.tsx mounted `/cases/:id` as
 * `<Route path="/cases/:id" component={CaseDetail} />`. wouter renders the
 * same element for /cases/A and /cases/B, and React keeps a component's state
 * when its type and position do not change — so `t` (take next), which
 * navigates from one case straight to the next, re-rendered ONE
 * CaseDetailPage with a new id. Everything in useState survived: the Resolve
 * dialog's disposition and notes (case-detail.tsx ResolveCaseDialog), the
 * comment draft, the info-request form. One Enter wrote A's verdict onto B.
 * The offense page has the same shape and the same `component=` mount.
 *
 * WHAT THIS PINS. Both record routes render their page with `key={params.id}`,
 * so a different id is a different page. The state that made the carry-over
 * dangerous is pinned as still living in useState (it is the key, not a
 * per-field reset, that protects it), and `t` still navigates by setLocation,
 * which is the path the key covers. No DOM runtime short of the headless-
 * Chrome harness exists in this suite, and a page-level mount needs the whole
 * data layer, so the remount itself is pinned at the route, where React's
 * own key semantics are the mechanism.
 *
 * Run: npx tsx tests/case-page-remounts-per-case.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. the record routes are keyed by the record ===");
{
  const app = read("client/src/App.tsx");
  ok(/<Route path="\/cases\/:id">\{\(params\) => <CaseDetail key=\{params\.id\} \/>\}<\/Route>/.test(app),
    "/cases/:id renders CaseDetail with key={params.id}");
  ok(/<Route path="\/offenses\/:id">\{\(params\) => <OffenseDetail key=\{params\.id\} \/>\}<\/Route>/.test(app),
    "/offenses/:id renders OffenseDetail with key={params.id}");
  ok(!/<Route path="\/cases\/:id" component=\{CaseDetail\} \/>/.test(app) && !/<Route path="\/offenses\/:id" component=\{OffenseDetail\} \/>/.test(app),
    "…and neither is mounted unkeyed through component= any more");
}

console.log("\n=== 2. the state the key protects, and the navigation it covers ===");
{
  const page = read("client/src/pages/case-detail.tsx");
  ok(/const \[disposition, setDisposition\] = useState\("true_positive"\);\s*const \[notes, setNotes\] = useState\(""\);/.test(page),
    "the Resolve dialog keeps its disposition and notes in useState — which is why a remount, not a re-point, is needed");
  // The draft lives in the Comments thread the page renders (one component for
  // every analyst page) — a child of the keyed page, so the key resets it too.
  const thread = read("client/src/components/CommentThread.tsx");
  ok(/<CommentThread\b/.test(page) && /const \[draft, setDraft\] = useState\(""\);/.test(thread), "…so does the comment draft");
  ok(/setLocation\(`\/cases\/\$\{data\.taken\.id\}`\);/.test(page),
    "`t` on the case page navigates to the next case by setLocation — the route the key covers");
  const rfi = read("client/src/components/CaseInfoRequestPanel.tsx");
  ok(/const \[recipient, setRecipient\] = useState\(""\);/.test(rfi) && /const \[question, setQuestion\] = useState\(""\);/.test(rfi),
    "…and the info-request form keeps its draft in useState too");
  ok(/const params = useParams<\{ id: string \}>\(\);\s*const caseId = params\.id;/.test(page),
    "the page reads its id from the route params, so the keyed element needs no props");
  const od = read("client/src/pages/offense-detail.tsx");
  ok(/const \{ id \} = useParams<\{ id: string \}>\(\);/.test(od), "…as does the offense page");
}

console.log("\n=== 3. README ===");
{
  const readme = read("README.md");
  ok(/opening a different case is a new page: nothing typed into the previous one/.test(readme),
    "README's case-page section says a different case is a new page");
}

console.log(`\n=== case-page-remounts-per-case: ${passed} passed, ${failed} failed ===`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
