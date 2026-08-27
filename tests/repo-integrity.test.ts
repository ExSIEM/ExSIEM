/**
 * A merge resolved by hand can leave the tree unbuildable, and nothing noticed.
 *
 * This ran three times in one session:
 *
 *   • `package.json` was committed to `main` with literal `<<<<<<< HEAD` /
 *     `>>>>>>> origin/main` markers around the version key. That is not a
 *     version skew — it is INVALID JSON, so `npm install`, `npm run <anything>`
 *     and Node's own package resolution all fail outright with
 *     `ERR_INVALID_PACKAGE_CONFIG`. `README.md` and `CHANGELOG.md` carried
 *     markers too.
 *   • Twice more, `VERSION` and `package.json` disagreed after a release was
 *     cut by hand around `tools/release-notes.mjs`, which writes all four
 *     surfaces atomically precisely so they cannot drift.
 *   • `package-lock.json` — the fifth surface — was resynced by hand in a
 *     commit of its own, and was five releases adrift again by the time this
 *     file was written. The release tool now writes it as well.
 *
 * Every one of those was found by the NEXT person to merge, not by the push
 * that introduced it. The existing version gate did not catch the markers
 * because it reads `package.json` with a REGEX — a broken file still satisfies
 * a regex. These checks are deliberately dumb and fast: parse the JSON, look
 * for markers, compare the two version surfaces. Cheap enough to run first,
 * and each one maps to an outage that actually happened.
 *
 * ONE CASE THIS FILE CANNOT REPORT, and it is the worst one. When
 * `package.json` itself is unparseable, Node refuses to start AT ALL —
 * `tsx`, `node -e`, every npm script — with `ERR_INVALID_PACKAGE_CONFIG`
 * before a line of this test runs. Verified by reproducing the exact incident:
 * the runner dies, not the assertion. So the marker/parse check ALSO runs as a
 * pure-shell CI step (`grep` + `python3 -c json.load`) ahead of everything
 * Node-based, because a guard written in the language that the defect disables
 * is no guard at all. The assertions below still earn their place: they cover
 * the duplicate key, the version drift and the changelog collision, none of
 * which stop Node from booting and all of which reached main.
 *
 * Run:  npx tsx tests/repo-integrity.test.ts
 *
 * Stump Industries, LLC
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { dirname, join, relative } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

/** Every tracked text file, minus the places a marker-looking line is content
 *  rather than a defect (this file documents the markers it hunts for). */
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "coverage", ".next", "attached_assets"]);
const TEXT = /\.(ts|tsx|js|jsx|cjs|mjs|json|md|sh|yml|yaml|sql|css|html|txt)$/;
function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const full = join(dir, name);
    let st; try { st = statSync(full); } catch { continue; }
    if (st.isDirectory()) walk(full, out);
    else if (TEXT.test(name) && st.size < 8 * 1024 * 1024) out.push(full);
  }
  return out;
}

function main() {
  console.log("\n=== package.json is valid JSON, not merely regex-shaped ===");
  {
    const raw = readFileSync(join(ROOT, "package.json"), "utf8");
    let pkg: any = null, parseErr = "";
    try { pkg = JSON.parse(raw); } catch (e: any) { parseErr = e.message; }
    ok(pkg !== null,
      `package.json parses — a file with conflict markers still satisfies the regex the version gate uses, so it shipped to main and broke npm install, npm run and Node's own resolution${parseErr ? `  [${parseErr}]` : ""}`);
    // A duplicate key is legal JSON (last wins) and is exactly what a
    // half-resolved conflict leaves behind, so parsing alone is not enough.
    const versionKeys = (raw.match(/^\s*"version"\s*:/gm) ?? []).length;
    ok(versionKeys === 1,
      `package.json declares "version" exactly once — a duplicate key parses fine and silently takes the LAST value, which is how a half-resolved conflict hides  [found ${versionKeys}]`);
    ok(pkg && typeof pkg.version === "string" && /^\d+\.\d+\.\d+$/.test(pkg.version),
      `…and it is a plain X.Y.Z string  [${pkg?.version}]`);
  }

  console.log("\n=== VERSION and package.json agree ===");
  {
    const v = readFileSync(join(ROOT, "VERSION"), "utf8").trim();
    let pkgV = "";
    try { pkgV = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")).version; } catch { /* reported above */ }
    ok(/^\d+\.\d+\.\d+$/.test(v), `VERSION is a plain X.Y.Z string  [${v}]`);
    ok(v === pkgV,
      `VERSION matches package.json — they drifted twice this session when a release was cut by hand around tools/release-notes.mjs, which writes all four surfaces atomically for exactly this reason  [VERSION ${v}, package.json ${pkgV}]`);

    // package-lock.json is the FIFTH surface, and it is the one that had been
    // quietly resynced by hand in its own commit — five releases after that it
    // was adrift again. npm warns on the mismatch and some versions refuse the
    // install outright, so the tool now writes it too. Stump Industries, LLC
    let lock: any = null;
    try { lock = JSON.parse(readFileSync(join(ROOT, "package-lock.json"), "utf8")); } catch { /* reported below */ }
    ok(lock !== null, "package-lock.json parses");
    ok(lock && lock.version === v && lock.packages?.[""]?.version === v,
      `package-lock.json carries the same version in BOTH places it records it — a stale lock makes npm ci warn about a mismatch, and it drifted because it was the one surface the release tool did not write  [lock ${lock?.version} / ${lock?.packages?.[""]?.version}, VERSION ${v}]`);
  }

  console.log("\n=== no unresolved conflict markers anywhere in the tree ===");
  {
    // Anchored to line start, and the three markers must appear TOGETHER: a
    // lone `=======` is a legitimate markdown rule, and `<<<<` shows up in
    // shell heredocs and in prose about merges (including this file).
    const START = /^<{7}\s/m, MID = /^={7}$/m, END = /^>{7}\s/m;
    const offenders: string[] = [];
    for (const f of walk(ROOT)) {
      const rel = relative(ROOT, f);
      if (rel === relative(ROOT, fileURLToPath(import.meta.url))) continue; // this file talks about them
      let s: string; try { s = readFileSync(f, "utf8"); } catch { continue; }
      if (START.test(s) && END.test(s) && MID.test(s)) offenders.push(rel);
    }
    ok(offenders.length === 0,
      `no tracked file carries an unresolved merge conflict — package.json reached main with markers in it and made the repo uninstallable${offenders.length ? `  [${offenders.slice(0, 6).join(", ")}]` : ""}`);
  }

  console.log("\n=== the CHANGELOG does not have two releases under one number ===");
  {
    const c = readFileSync(join(ROOT, "CHANGELOG.md"), "utf8");
    const headers = [...c.matchAll(/^## \[(\d+\.\d+\.\d+)\]/gm)].map((m) => m[1]);
    const dupes = headers.filter((v, i) => headers.indexOf(v) !== i);
    ok(dupes.length === 0,
      `each version appears once — a repeated header means two different releases claim one number, which is what a "keep both sides" conflict resolution produces${dupes.length ? `  [${[...new Set(dupes)].join(", ")}]` : ""}`);
    ok(headers.length > 0 && headers[0] === readFileSync(join(ROOT, "VERSION"), "utf8").trim(),
      `…and the newest entry is the version being shipped  [top ${headers[0]}]`);
  }

  console.log("\n=== a parser-corpus label names exactly one fixture ===");
  {
    // Corpus tests look lines up BY LABEL. When two files reuse a label the
    // lookup silently returns whichever sorts first, so an assertion written
    // about one record starts grading a different one — and fails for a reason
    // that has nothing to do with the code under test. That happened twice:
    // once on `fastly-waf-block` (a syslog line and a JSON one) and once on
    // `suricata-eve-alert`, where a newly added log4j alert with no http
    // sub-object displaced the case an assertion was written against.
    //
    // The rule is deliberately "one label, one FIXTURE FILE": several lines
    // under one label inside a single file is a legitimate way to express
    // variants of the same case, and the by-label helpers take the first.
    const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
    const filesByLabel = new Map<string, Set<string>>();
    for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
      let entries: any[];
      try { entries = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
      if (!Array.isArray(entries)) continue;
      for (const e of entries) {
        if (!e?.label || !e?.line) continue;
        if (!filesByLabel.has(e.label)) filesByLabel.set(e.label, new Set());
        filesByLabel.get(e.label)!.add(f);
      }
    }
    const collisions = [...filesByLabel].filter(([, fs]) => fs.size > 1);
    ok(collisions.length === 0,
      `no corpus label is used by more than one fixture file — a reused label makes a by-label lookup return whichever file sorts first, so a test silently starts asserting about a different record${
        collisions.length ? `  [${collisions.slice(0, 5).map(([l, fs]) => `${l}: ${[...fs].join(" + ")}`).join("; ")}${collisions.length > 5 ? `, +${collisions.length - 5} more` : ""}]` : ""}`);
  }

  console.log("\n=== the release tool retires the previous Latest banner ===");
  {
    // The README may carry exactly one "Latest" banner, and for a long time
    // demoting the previous one was the author's job. It was forgotten often
    // enough — most reliably when two sessions cut releases close together —
    // that a red build reading "found 2 Latest banners" became routine, and
    // each one had to be repaired on main. The tool now demotes on its own.
    // This checks the demotion patterns still cover BOTH spellings the README
    // has used, without running the tool or touching any tracked file.
    const tool = readFileSync(join(ROOT, "tools/release-notes.mjs"), "utf8");
    const demotes = /\.replace\(\/\^> \\\*\\\*Latest/.test(tool);
    ok(demotes,
      "tools/release-notes.mjs demotes the existing Latest banner rather than leaving it to the author");

    // The samples are run through the patterns LIFTED FROM THE TOOL, not a
    // copy of them pasted here. The copy is what let 2.1059.0 go red: the
    // README carried a `v`-prefixed banner, the tool's patterns did not match
    // it, and this assertion passed anyway because it was checking its own
    // duplicate rather than the shipped code.
    const rules = [...tool.matchAll(/\.replace\(\/(\^> \\\*\\\*Latest[^/]*)\/gm,\s*"([^"]*)"\)/g)]
      .map(([, body, repl]) => [new RegExp(body, "gm"), repl] as const);
    // Pinning the COUNT was itself the brittle thing: a third spelling reached
    // main (`> **Latest (X.Y.Z):** text`, colon inside the bold span), the tool
    // correctly grew a pattern for it, and this assertion failed on the fix.
    // What matters is that the patterns are extractable and that every spelling
    // the README has carried is demoted — which the check below actually
    // tests. The count is not the property.
    ok(rules.length >= 2,
      `the demotion patterns are readable out of the tool source (found ${rules.length})`);

    // Every spelling the README has actually carried, both with and without
    // the optional `v`. A version prefix is cosmetic to a reader and invisible
    // to a pattern that does not allow for it.
    const sample = [
      '> **Latest (2.1.0)** — parenthesised form.',
      '> **Latest (2.0.0) — inline form.**',
      '> **Latest (v2.1.0)** — parenthesised, v-prefixed.',
      '> **Latest (v2.0.0) — inline, v-prefixed.**',
      // The spelling that reached main and was not demoted, leaving two
      // "Latest" banners and a red build.
      '> **Latest (2.2.0):** colon inside the bold span.',
      '> **Latest (v2.2.0):** colon, v-prefixed.',
    ].join("\n\n");
    const demoted = rules.reduce((text, [re, repl]) => text.replace(re, repl), sample);
    ok(!/\*\*Latest/.test(demoted),
      `every banner spelling is demoted by the tool's own patterns  [${demoted.replace(/\n+/g, " | ")}]`);
  }

  console.log(`\nrepo-integrity: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("The tree is buildable and internally consistent.");
  process.exit(0);
}
main();
