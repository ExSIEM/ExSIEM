/**
 * Token rotation must never claim clipboard success it did not have.
 *
 * WHAT WENT WRONG. The 2.856.0 review (EX27-003, MEDIUM) confirmed that
 * rotating a log-source API token invalidated the old credential server-side,
 * then the page ran `void copyText(data.token)` and immediately toasted
 * "New API token copied to clipboard". `copyText` returns `false` whenever
 * both clipboard paths fail — which is the NORMAL state on the plain-HTTP
 * on-prem deployments the legacy fallback exists for, and any browser that
 * denies clipboard access. The plaintext token exists only in that one
 * response (the server stores a hash), so an administrator following the
 * toast pasted nothing, with the integration already broken and no recovery
 * short of rotating again.
 *
 * HOW THIS TESTS IT. Two layers:
 *   1. The real `client/src/lib/copyText.ts` is imported and driven through
 *      every environment the defect involved — secure context, clipboard
 *      denied, insecure origin (no navigator.clipboard), execCommand refusal,
 *      and no DOM at all — asserting the boolean contract the page now relies
 *      on. Stubbed `navigator`/`document` globals, not a source grep: a
 *      helper that stops reporting failure honestly fails here.
 *   2. Source contracts on the rotation flow and a sweep of every client
 *      call site, so the anti-pattern (discard the result, claim success)
 *      cannot quietly return — on this page or any other.
 *
 * Run:
 *   npx tsx tests/token-rotation-clipboard.test.ts
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { dirname, join, relative } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..");

// ── Stubs ────────────────────────────────────────────────────────────────────
// `copyText` touches only navigator.clipboard.writeText and the
// textarea/execCommand legacy path, so a handful of plain objects model every
// browser posture it distinguishes.

type Env = {
  clipboard?: { writeText: (t: string) => Promise<void> };
  execCommand?: (cmd: string) => boolean;
  withDocument: boolean;
};

const seen = {
  writtenViaApi: [] as string[],
  writtenViaTextarea: [] as string[],
  appended: 0,
  removed: 0,
};

function installEnv(env: Env) {
  seen.writtenViaApi.length = 0;
  seen.writtenViaTextarea.length = 0;
  seen.appended = 0;
  seen.removed = 0;

  Object.defineProperty(globalThis, "navigator", {
    value: env.clipboard ? { clipboard: env.clipboard } : {},
    configurable: true,
  });

  if (!env.withDocument) {
    // Simulates the helper being called where no DOM exists at all; the
    // ReferenceError must be swallowed, not thrown into the click handler.
    delete (globalThis as any).document;
    return;
  }
  const doc: any = {
    createElement: (_tag: string) => {
      const ta: any = {
        value: "",
        style: {},
        setAttribute: () => {},
        select: () => { seen.writtenViaTextarea.push(ta.value); },
      };
      return ta;
    },
    // A real DOM sets el.parentNode on append and clears it on remove; the
    // helper's finally-cleanup navigates `ta.parentNode.removeChild(ta)`, so a
    // mock that skips parentNode makes correct cleanup code look leaky.
    body: {
      appendChild: (el: any) => { seen.appended++; el.parentNode = doc.body; },
      removeChild: (el: any) => { seen.removed++; el.parentNode = null; },
    },
    execCommand: (cmd: string) => env.execCommand ? env.execCommand(cmd) : false,
  };
  Object.defineProperty(globalThis, "document", { value: doc, configurable: true });
}

const { copyText } = await import("../client/src/lib/copyText");

// ── 1. The helper's boolean contract, per environment ────────────────────────
console.log("── copyText contract ──");

{
  installEnv({
    clipboard: { writeText: async (t) => { seen.writtenViaApi.push(t); } },
    withDocument: true,
  });
  const r = await copyText("tok-secure");
  ok(r === true, "secure context: resolves true");
  ok(seen.writtenViaApi[0] === "tok-secure", "secure context: the exact token reached the clipboard API");
  ok(seen.appended === 0, "secure context: legacy textarea path not touched");
}

{
  installEnv({
    clipboard: { writeText: async () => { throw new DOMException("denied", "NotAllowedError"); } },
    execCommand: () => true,
    withDocument: true,
  });
  const r = await copyText("tok-denied");
  ok(r === true, "clipboard denied: falls back to execCommand and reports its success");
  ok(seen.writtenViaTextarea[0] === "tok-denied", "clipboard denied: the token reached the fallback textarea");
  ok(seen.appended === 1 && seen.removed === 1, "clipboard denied: fallback textarea is cleaned up");
}

{
  // Insecure origin: navigator.clipboard is undefined outside secure contexts.
  installEnv({ execCommand: () => true, withDocument: true });
  const r = await copyText("tok-http");
  ok(r === true, "insecure origin: legacy path used and reported");
  ok(seen.writtenViaTextarea[0] === "tok-http", "insecure origin: the token reached the fallback textarea");
}

{
  installEnv({ execCommand: () => false, withDocument: true });
  ok((await copyText("tok-refused")) === false, "execCommand refuses: reports false — the bit the toast used to ignore");
}

{
  installEnv({ execCommand: () => { throw new Error("no clipboard"); }, withDocument: true });
  ok((await copyText("tok-throw")) === false, "execCommand throws: reports false, does not throw into the caller");
}

{
  installEnv({ withDocument: false });
  let threw = false, r: boolean | undefined;
  try { r = await copyText("tok-nodom"); } catch { threw = true; }
  ok(!threw && r === false, "no DOM at all: reports false without throwing");
}

// ── 2. The rotation flow honors that contract ────────────────────────────────
console.log("── rotation flow source contract ──");

const pageSrc = readFileSync(join(ROOT, "client/src/pages/log-sources.tsx"), "utf8");

// Lift the rotateTokenMutation declaration so the assertions cannot be
// satisfied by an `await copyText` somewhere unrelated on this 2,000-line page.
function liftBlock(src: string, marker: string): string {
  const start = src.indexOf(marker);
  if (start < 0) return "";
  let depth = 0, i = src.indexOf("(", start);
  const from = i;
  for (; i < src.length; i++) {
    if (src[i] === "(") depth++;
    else if (src[i] === ")") { depth--; if (depth === 0) break; }
  }
  return src.slice(from, i + 1);
}

const rotation = liftBlock(pageSrc, "const rotateTokenMutation");
ok(rotation.length > 200, "found rotateTokenMutation in log-sources.tsx");
ok(/await\s+copyText\(/.test(rotation), "rotation awaits copyText — the result is no longer discarded");
ok(!/void\s+copyText\(/.test(rotation.replace(/^\s*\/\/.*$/gm, "")), "rotation has no fire-and-forget copyText call");
const successToast = rotation.match(/if\s*\(copied\)\s*\{[\s\S]*?toast\([\s\S]*?copied to clipboard/i);
ok(!!successToast, "the 'copied to clipboard' toast is inside the copied===true branch");
ok(/setUncopiedToken\(data\.token\)/.test(rotation), "on copy failure the plaintext is retained for the recovery dialog");

// The recovery dialog itself: opens only off the retained token, can be retried
// and downloaded, and cannot be dismissed by a stray escape/overlay click —
// closing it loses the credential permanently.
const dialogLine = pageSrc.split("\n").find((l) => l.includes("open={!!uncopiedToken}")) ?? "";
ok(dialogLine.includes("<Dialog"), "recovery dialog opens off the retained token");
ok(!dialogLine.includes("onOpenChange"), "recovery dialog has no onOpenChange — no accidental dismissal path");
ok(/data-testid="uncopied-token"/.test(pageSrc), "recovery dialog renders the token itself");
ok(/Copy again/.test(pageSrc), "recovery dialog offers a copy retry");
ok(/exsiem-log-source-token\.txt/.test(pageSrc), "recovery dialog offers a download — works exactly where the copy failed");

// ── 3. No client call site may claim success while discarding the result ─────
// The review noted the same discard on several lower-impact pages. Silent
// fire-and-forget is tolerable (nothing is claimed); claiming "copied" while
// ignoring the boolean is the defect, wherever it appears next.
console.log("── client-wide call-site sweep ──");
{
  const tsxFiles: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      const st = statSync(full);
      if (st.isDirectory()) walk(full);
      else if (/\.(ts|tsx)$/.test(name)) tsxFiles.push(full);
    }
  };
  walk(join(ROOT, "client/src"));
  ok(tsxFiles.length > 100, `client source enumerated (${tsxFiles.length} files)`);

  const offenders: string[] = [];
  let callSites = 0;
  for (const file of tsxFiles) {
    const lines = readFileSync(file, "utf8").split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      if (trimmed.startsWith("//") || trimmed.startsWith("*")) continue;
      if (!/\bcopyText\(/.test(line) || /import\b/.test(line)) continue;
      callSites++;
      // A used result: awaited, chained, assigned, or tested. The chained form
      // allows one level of nested parentheses in the argument
      // (`copyText(String(x)).then(…)`), which `[^)]*` could not see past.
      const used = /await\s+copyText\(|copyText\((?:[^()]|\([^()]*\))*\)\s*\.then|=\s*(await\s+)?copyText\(|if\s*\(\s*await\s+copyText\(/.test(line);
      if (used) continue;
      // Discarded result: only a defect if the surrounding handler then claims
      // success. Five lines is wider than any observed toast call sits from
      // its trigger.
      const after = lines.slice(i + 1, i + 6).join("\n");
      if (/toast\(|title:/.test(after) && /copied/i.test(after)) {
        offenders.push(`${relative(ROOT, file)}:${i + 1}`);
      }
    }
  }
  ok(callSites >= 10, `sweep saw a plausible number of copyText call sites (${callSites})`);
  ok(offenders.length === 0,
    `no call site discards the result and then claims "copied" (found: ${offenders.join(", ") || "none"})`);
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  token rotation clipboard: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed) { fails.forEach((f) => console.log("  ✗ " + f)); process.exit(1); }
console.log("\n✅ a rotated token is never reported copied unless it was.");
