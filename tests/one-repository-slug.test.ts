/** ExSIEM — release regression test. */
/**
 * The repository is named in ONE place, and nothing in the tree names another.
 *
 * The project moved from the `Arkus626` user to the `ExSIEM` organisation.
 * `install.sh` was updated — in three places, because it carried three separate
 * literals of the clone URL. Twenty-one other places were not, and they were
 * not all cosmetic:
 *
 *   - `server/updateService.ts` asked `api.github.com/repos/Arkus626/
 *     ExSIEM-fixed/releases/latest`. GitHub redirects a moved repository, so
 *     this kept working — until the day the old owner creates a repository of
 *     that name again, at which point the redirect resolves to THAT repository
 *     and the update check reads a stranger's releases.
 *   - `tools/fetch-agent-msi.sh` defaulted `EXSIEM_RELEASE_REPO` to the same
 *     stale slug, and what it fetches from there is a Windows installer.
 *   - The Support and License pages sent operators to issues and a wiki under
 *     an owner that no longer holds the project.
 *   - Both Go add-on modules declared a module path under the old owner
 *     (`Arkus626/exsiem-fixed/…` on the GitHub host), which `go get` cannot
 *     resolve — wrong owner AND wrong case. (Quoted here as a bare slug: this
 *     file's own hosted-URL scan rightly refuses a `github.com/<old owner>`
 *     spelling even in prose, and did so to this header.)
 *   - `GETTING_STARTED.md` said clone from the new owner while `README.md` said
 *     curl from the old one. Two install guides, two answers.
 *
 * So the owner lives in `shared/brand.ts`, beside the product and vendor names
 * and for the same reason. Everything that can import it does. The files that
 * cannot — install.sh (it runs before any clone exists), package.json, the Helm
 * chart, .env.example, go.mod and the docs — are held to it here, by reading
 * the value out of brand.ts rather than restating it.
 *
 * Run: npx tsx tests/one-repository-slug.test.ts
 */
import { execFileSync } from "node:child_process";
import { readFileSync, existsSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  BRAND_REPO_OWNER, BRAND_REPO_NAME, BRAND_REPO_SLUG, BRAND_REPO_URL, BRAND_REPO_API, BRAND_REPO_ISSUES,
  BRAND_RELEASE_REPO_OWNER, BRAND_RELEASE_REPO_NAME, BRAND_RELEASE_REPO_SLUG, BRAND_RELEASE_REPO_URL,
} from "@shared/brand";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

// The only files allowed to name the old owner, and only in prose, because
// explaining the move is their job. A comment is otherwise NOT a free pass:
// .env.example is nothing but comments, and its stale
// `# EXSIEM_RELEASE_REPO=Arkus626/…` line is exactly what an operator copies.
const PROSE_FILES = new Set(["shared/brand.ts", "install.sh", "tools/fetch-agent-msi.sh",
                             "tests/one-repository-slug.test.ts", "server/scim.ts"]);

console.log("\n── 1. one place says who owns the repository ──");
{
  const brand = read("shared/brand.ts");
  // BRAND_REPO_WIKI is gone on purpose: the repository is private during the
  // beta, so its wiki was a 404 for every tester the Support Access page sent
  // there. Help links use BRAND_SUPPORT_URL (help-links-reach-the-support-site).
  for (const k of ["BRAND_REPO_OWNER", "BRAND_REPO_NAME", "BRAND_REPO_SLUG", "BRAND_REPO_URL", "BRAND_REPO_API", "BRAND_REPO_ISSUES"])
    ok(new RegExp(`^export const ${k}\\b`, "m").test(brand), `shared/brand.ts exports ${k}`);
  ok(BRAND_REPO_SLUG === `${BRAND_REPO_OWNER}/${BRAND_REPO_NAME}`, `the slug composes from owner and name (${BRAND_REPO_SLUG})`);
  ok(BRAND_REPO_URL === `https://github.com/${BRAND_REPO_SLUG}`, "…and the URL from the slug");
  ok(BRAND_REPO_API === `https://api.github.com/repos/${BRAND_REPO_SLUG}`, "…and the API root from the slug");
  // The composed forms, not a second literal of the host.
  ok(/BRAND_REPO_URL = `https:\/\/github\.com\/\$\{BRAND_REPO_SLUG\}`/.test(brand) &&
     /BRAND_REPO_ISSUES = `\$\{BRAND_REPO_URL\}\/issues`/.test(brand),
    "…each built by interpolation, so the owner appears exactly once");
  // The SECOND repository, and the only other one: the public release
  // repository, which holds release files and never source. Same discipline.
  ok(BRAND_RELEASE_REPO_SLUG === `${BRAND_RELEASE_REPO_OWNER}/${BRAND_RELEASE_REPO_NAME}` &&
     BRAND_RELEASE_REPO_URL === `https://github.com/${BRAND_RELEASE_REPO_SLUG}` &&
     /BRAND_RELEASE_REPO_URL = `https:\/\/github\.com\/\$\{BRAND_RELEASE_REPO_SLUG\}`/.test(brand),
    `the public release repository composes the same way (${BRAND_RELEASE_REPO_SLUG})`);
  ok(BRAND_RELEASE_REPO_SLUG.toLowerCase() !== BRAND_REPO_SLUG.toLowerCase(),
    "…and is a different repository from the private source one");
}

console.log("\n── 2. no tracked file names a different owner ──");
{
  // Every file git tracks, minus the two that record history: CHANGELOG.md is
  // written by the release tool, and README's release-note banners are the log
  // of what each release did. .github/CODEOWNERS is excluded on purpose too —
  // `@Arkus626` there is a GitHub USERNAME with review rights, not a repository
  // path, and the account is unchanged by the move.
  const tracked = execFileSync("git", ["ls-files", "-z"], { cwd: ROOT, encoding: "utf8", maxBuffer: 1 << 28 })
    .split("\0").filter(Boolean)
    .filter((f) => f !== "CHANGELOG.md" && f !== ".github/CODEOWNERS" && !f.startsWith("dist/"))
    // This file quotes wrong names on purpose, as the counterexamples it hunts.
    .filter((f) => f !== "tests/one-repository-slug.test.ts");
  ok(tracked.length > 500, `${tracked.length} tracked files scanned`);

  const isBanner = (l: string) => /^> \*\*\d+\.\d+\.\d+/.test(l);
  const isComment = (l: string) => /^\s*(#|\/\/|\*|\/\*)/.test(l);
  // A comment is NOT a free pass in general: .env.example is nothing but
  // comments, and the stale `# EXSIEM_RELEASE_REPO=Arkus626/…` line in it is
  // exactly what an operator copies. Only these four files may name the old
  // owner, and only in prose, because explaining the move is their job.
  const PROSE = PROSE_FILES;
  // A fetchable URL: whoever reads it will follow it, comment or not.
  const HOSTED = new RegExp(`(?:github\\.com|raw\\.githubusercontent\\.com|api\\.github\\.com/repos)/([A-Za-z0-9][A-Za-z0-9_.-]*)/(${BRAND_REPO_NAME})(?![-\\w])`, "gi");
  // A bare owner/repo slug — a config value, a go.mod module path, a gh argument.
  // Skipped in comments, where the old slug is quoted to explain the move, and
  // never matched when the owner segment is itself part of a filesystem path.
  // Not followed by another word either: "Program Files/ExSIEM Agent" is a path.
  const BARE = new RegExp(`(?<![\\w./-])([A-Za-z0-9][A-Za-z0-9_.-]*)/(${BRAND_REPO_NAME})(?![-\\w]|\\s\\w)`, "g");

  const wrong: string[] = [];
  for (const f of tracked) {
    const p = join(ROOT, f);
    if (!existsSync(p)) continue;
    let body: string;
    try { body = readFileSync(p, "utf8"); } catch { continue; }
    if (!body.includes(BRAND_REPO_NAME) && !body.toLowerCase().includes(BRAND_REPO_NAME.toLowerCase())) continue;
    body.split("\n").forEach((line, i) => {
      if (isBanner(line)) return;
      for (const m of line.matchAll(HOSTED)) {
        // A fork placeholder (github.com/your-username/exsiem) is not a claim about where this project lives.
        if (/^(your[-_]|<|\{|ORG$|OWNER$)/i.test(m[1])) continue;
        if (m[1] !== BRAND_REPO_OWNER || m[2] !== BRAND_REPO_NAME) wrong.push(`${f}:${i + 1} ${m[0]}`);
      }
      if (isComment(line) && PROSE.has(f)) return;
      for (const m of line.matchAll(BARE))
        // A dotted "owner" is a host (github.com/ExSIEM): with owner and name
        // both "ExSIEM", the host's own path segment is not a second slug.
        if (m[1] !== BRAND_REPO_OWNER && !m[1].includes(".")) wrong.push(`${f}:${i + 1} ${m[0]}`);
    });
  }
  ok(wrong.length === 0,
    `every repository reference is ${BRAND_REPO_SLUG}${wrong.length ? ` — ${wrong.length} wrong: ` + wrong.slice(0, 6).join(" | ") : ""}`);
  // …and the scan has to actually see them, or it passes by finding nothing.
  ok(/github\.com\/ExSIEM\/ExSIEM(?![-\w])/.test(read("README.md")), "the scan's own pattern matches the README install URL");
  // The prose exemption may not outlive the prose it excuses.
  const stale = [...PROSE].filter((f) => f !== "tests/one-repository-slug.test.ts" &&
    !/Arkus626|StumpIndustries\/ExSIEM/.test(existsSync(join(ROOT, f)) ? read(f) : ""));
  ok(stale.length === 0, `each prose-exempt file still explains the wrong name it replaced (${stale.join(", ") || "all do"})`);
}

console.log("\n── 2b. and no file invents a DIFFERENT repository for this project ──");
{
  // The scan above keys on the repository NAME, so it could not see
  // `github.com/StumpIndustries/ExSIEM` — the vendor name written where the
  // owner belongs, naming a repository that has never existed under any owner.
  // It sat in the SCIM ServiceProviderConfig, a discovery document an identity
  // provider FETCHES and shows to the administrator wiring up provisioning, so
  // it was a 404 on their configuration screen. Rule: any github.com URL whose
  // owner or repo mentions this project at all must be exactly ours. Third
  // parties (SigmaHQ/sigma, cilium/ebpf) are untouched by it.
  const tracked = execFileSync("git", ["ls-files", "-z"], { cwd: ROOT, encoding: "utf8", maxBuffer: 1 << 28 })
    .split("\0").filter(Boolean).filter((f) => f !== "CHANGELOG.md" && !f.startsWith("dist/"));
  const OURS = /github\.com\/([A-Za-z0-9][A-Za-z0-9_.-]*)\/([A-Za-z0-9][A-Za-z0-9_.-]*)/g;
  const mentionsUs = (x: string) => /exsiem|stumpindustries/i.test(x);
  const wrong: string[] = [];
  const linksIn: Array<[string, number, string]> = [];
  // A link INTO the tree is a /blob/ link into THIS repository — by the literal
  // github.com/<slug> or by the interpolated BRAND_REPO_URL / BRAND_REPO_SLUG.
  // Every one on a line is checked, not only the first. A /blob/ link into
  // another repository is not one: this check used to read every GitHub /blob/
  // link as ours, so a lockfile's ldapjs links passed because their file names
  // (package.json, README.md) also exist here, and an OSV record's
  // github/advisory-database reference failed because its GHSA file does not.
  const slugRe = BRAND_REPO_SLUG.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  const intoTree = (line: string) => [...line.matchAll(new RegExp(
    `(?:github\\.com/${slugRe}|\\$\\{BRAND_REPO_URL\\}|\\$\\{BRAND_REPO_SLUG\\})/blob/[A-Za-z0-9._/-]+?/((?:docs/)?[A-Za-z0-9._-]+\\.(?:md|ts|tsx|sh|yml|yaml|json))`, "gi"))].map((m) => m[1]);
  ok(JSON.stringify(intoTree("documentationUri: `${BRAND_REPO_URL}/blob/main/docs/USER_MANAGEMENT_GUIDE.md`")) === JSON.stringify(["docs/USER_MANAGEMENT_GUIDE.md"])
    && JSON.stringify(intoTree(`see https://github.com/${BRAND_REPO_SLUG}/blob/main/README.md and https://github.com/${BRAND_REPO_SLUG.toLowerCase()}/blob/v2/docs/CONFIGURATION.md`)) === JSON.stringify(["README.md", "docs/CONFIGURATION.md"]),
    "a link into this repository is found by the literal slug (any case) and by the interpolated constant, every one on the line");
  ok(intoTree("https://github.com/github/advisory-database/blob/main/advisories/github-reviewed/2020/07/GHSA-p6mc-m468-83gw/GHSA-p6mc-m468-83gw.json").length === 0
    && intoTree("https://github.com/ldapjs/node-ldapjs/blob/master/README.md").length === 0,
    "…and a /blob/ link into another repository (an OSV advisory reference, a lockfile's licence link) is not a link into the tree");
  for (const f of tracked) {
    if (!existsSync(join(ROOT, f))) continue;
    let body: string; try { body = readFileSync(join(ROOT, f), "utf8"); } catch { continue; }
    // …and admit a file whose only host comes from the constant, or the SCIM
    // line — whose host IS the constant — is skipped before it is ever read.
    if (!/github\.com|BRAND_REPO_URL|BRAND_REPO_SLUG/.test(body)) continue;
    body.split("\n").forEach((line, i) => {
      if (/^> \*\*\d+\.\d+\.\d+/.test(line)) return;
      if (/^\s*(#|\/\/|\*)/.test(line) && PROSE_FILES.has(f)) return;
      for (const m of line.matchAll(OURS)) {
        const owner = m[1], repo = m[2].replace(/\.git$/, "");
        // `github.com/your-username/exsiem.git` is a fork placeholder in the
        // contributing guide, not a claim about where this project lives.
        if (/^(your[-_]|<|\{|ORG$|OWNER$)/i.test(owner)) continue;
        if (!mentionsUs(owner) && !mentionsUs(repo)) continue;
        if (`${owner}/${repo}` !== BRAND_REPO_SLUG && `${owner}/${repo}` !== BRAND_RELEASE_REPO_SLUG) wrong.push(`${f}:${i + 1} ${owner}/${repo}`);
      }
      // A link INTO the tree has to name something in it. The host may be the
      // literal github.com or the interpolated BRAND_REPO_URL — the first draft
      // of this check required the literal, so the fixed SCIM line (which gets
      // its host from the constant) fell straight out of the scan and a link to
      // a file that does not exist passed.
      for (const p of intoTree(line)) linksIn.push([f, i + 1, p]);
    });
  }
  ok(wrong.length === 0,
    `every repository named for this project is ${BRAND_REPO_SLUG} or the public ${BRAND_RELEASE_REPO_SLUG}${wrong.length ? ` — ${wrong.length} wrong: ` + wrong.slice(0, 5).join(" | ") : ""}`);
  const dead = linksIn.filter(([, , path]) => !existsSync(join(ROOT, path)));
  ok(dead.length === 0,
    `every /blob/ link into the tree names a file that is in it (${linksIn.length} checked)${dead.length ? " — missing: " + dead.map(([f, l, pp]) => `${f}:${l} ${pp}`).join(" | ") : ""}`);
  ok(linksIn.length > 0, "…and the check found at least one such link to verify");
}

console.log("\n── 3. the runtime readers import it, they do not restate it ──");
for (const f of ["server/lib/releaseDownloads.ts", "server/updateService.ts", "client/src/pages/support.tsx", "client/src/pages/license.tsx"]) {
  const body = read(f);
  ok(/from "@shared\/brand"/.test(body) || (f === "server/updateService.ts" && /from "\.\/lib\/releaseDownloads"/.test(body)),
    `${f} imports from @shared/brand (the update check through server/lib/releaseDownloads.ts)`);
  const hosts = body.split("\n").filter((l) => /\b(github\.com|api\.github\.com)\b/.test(l) && !/^\s*(\/\/|\*)/.test(l));
  ok(hosts.length === 0, `${f} writes no GitHub host of its own${hosts.length ? " — " + hosts[0].trim().slice(0, 70) : ""}`);
}
{
  const upd = read("server/updateService.ts");
  // The private source repository answers a server 404 during the beta; the
  // check reads latest.json from the public release repository instead.
  ok(/releaseFileUrl\(LATEST_MANIFEST\)/.test(upd) && !/BRAND_REPO_API/.test(upd),
    "the update check reads latest.json from the public release repository, never the private one's API");
  // These two pinned links into the repository's issues and wiki — the right
  // repository, which is what this gate checks, but a PRIVATE one during the
  // beta, so a 404 for the testers they were shown to. They link to the support
  // site now; tests/help-links-reach-the-support-site.test.ts renders both pages
  // and fails any user-facing link into the private repository.
  const sup = read("client/src/pages/support.tsx");
  ok((sup.match(/href=\{BRAND_SUPPORT_URL\}/g) ?? []).length === 2 && !/BRAND_REPO_(ISSUES|WIKI|URL)/.test(sup),
    "Support links its issue and documentation buttons to the shared support-site URL, never the private repository");
  const lic = read("client/src/pages/license.tsx");
  ok(/href=\{BRAND_SUPPORT_URL\}/.test(lic) && !/BRAND_REPO_(ISSUES|WIKI|URL)/.test(lic), "License links its setup guide to the shared support-site URL");
}

console.log("\n── 4. install.sh carries ONE literal, and passes it on ──");
{
  const install = read("install.sh");
  const live = install.split("\n").filter((l) => !/^\s*#/.test(l));
  const literals = live.filter((l) => l.includes(`${BRAND_REPO_OWNER}/${BRAND_REPO_NAME}`));
  ok(literals.length === 1, `exactly one line names the repository (${literals.length}): ${literals[0]?.trim() ?? "none"}`);
  ok(new RegExp(`^GITHUB_SLUG="${BRAND_REPO_SLUG}"$`, "m").test(install), `…and it is GITHUB_SLUG="${BRAND_REPO_SLUG}"`);
  ok(/^GITHUB_REPO="https:\/\/github\.com\/\$\{GITHUB_SLUG\}\.git"$/m.test(install) &&
     /^GITHUB_ISSUES="https:\/\/github\.com\/\$\{GITHUB_SLUG\}\/issues"$/m.test(install),
    "…with the clone URL and the issues URL derived from it");

  // The two generated scripts clone inside a SINGLE-QUOTED heredoc, so the value
  // has to be baked into their preamble — the same reason APP_PORT is. Render
  // the real preambles and read back what they would write.
  for (const [name, varName] of [["exsiem-update", "_upd"], ["exsiem-rollback", "_rb"]] as const) {
    const pre = new RegExp(`cat > "\\$${varName}" <<EOF\\n([\\s\\S]*?)\\nEOF\\n`).exec(install)?.[1] ?? "";
    ok(pre !== "", `${name}: its install-time preamble is extractable`);
    // The preamble is prose with apostrophes in it, so it goes to a file and is
    // sourced — quoting it into `bash -c` broke on the first "doesn't".
    const rendered = (() => {
      const script = join(tmpdir(), `exsiem-preamble-${name}-${process.pid}.sh`);
      try {
        writeFileSync(script, `cat <<EOF\n${pre}\nEOF\n`);
        return execFileSync("bash", [script], {
          encoding: "utf8",
          env: {
            ...process.env,
            SERVICE_USER: "exsiem", INSTALL_DIR: "/opt/exsiem",
            UPDATE_STATE_DIR: "/var/lib/exsiem-updates", APP_PORT: "5000",
            GITHUB_SLUG: BRAND_REPO_SLUG, GITHUB_REPO: `https://github.com/${BRAND_REPO_SLUG}.git`,
          },
        });
      } catch (e: any) { return `__ERR__ ${e.stderr ?? ""}`; }
      finally { rmSync(script, { force: true }); }
    })();
    ok(rendered.includes(`GITHUB_REPO="https://github.com/${BRAND_REPO_SLUG}.git"`),
      `${name}: the rendered preamble bakes in the canonical clone URL`);
    const bodyRe = new RegExp(`cat >> "\\$${varName}" <<'[A-Z]+EOF'\\n([\\s\\S]*?)\\n[A-Z]+EOF\\n`);
    const body = bodyRe.exec(install)?.[1] ?? "";
    ok(body !== "" && /git/.test(body), `${name}: its single-quoted body is extractable`);
    ok(!/https:\/\/github\.com\//.test(body), `${name}: its body clones "$GITHUB_REPO", never a literal of its own`);
  }
}

console.log("\n── 5. the MSI fetch resolves the default from source — the PUBLIC release repository ──");
{
  const fam = read("tools/fetch-agent-msi.sh");
  ok(!new RegExp(`EXSIEM_RELEASE_REPO:-[A-Za-z0-9]`).test(fam),
    "the default is not a literal slug in the script");
  // Run the script's OWN extraction lines against shared/brand.ts.
  const lines = fam.split("\n").filter((l) => /^_(brand|repo_owner|repo_name)=/.test(l)).join("\n");
  ok(lines.split("\n").length === 3, "the brand path and both extraction lines found in the script");
  const resolved = (() => {
    try {
      return execFileSync("bash", ["-c", `set -e\nhere='${ROOT}'\n${lines}\necho "$_repo_owner/$_repo_name"`], { encoding: "utf8" }).trim();
    } catch (e: any) { return `__ERR__ ${e.stderr ?? ""}`; }
  })();
  // The public release repository: the private source one answers a server
  // 404 during the beta, so the MSI is downloaded from where CI copies it.
  ok(resolved === BRAND_RELEASE_REPO_SLUG, `the script's own sed resolves to ${BRAND_RELEASE_REPO_SLUG} (got ${resolved})`);
  // A brand.ts that cannot be read must fail loudly, not silently default to "/".
  ok(/Could not read BRAND_RELEASE_REPO_OWNER\/BRAND_RELEASE_REPO_NAME/.test(fam) && /exit 1/.test(fam),
    "…and an unreadable brand.ts exits instead of fetching from \"/\"");
}

console.log("\n── 6. the metadata and the documented default agree ──");
{
  const pkg = JSON.parse(read("package.json")) as { homepage?: string; repository?: { url?: string }; bugs?: { url?: string } };
  ok(pkg.homepage === `${BRAND_REPO_URL}#readme`, `package.json homepage is ${BRAND_REPO_URL}#readme`);
  ok(pkg.repository?.url === `git+${BRAND_REPO_URL}.git`, "…repository.url matches");
  ok(pkg.bugs?.url === BRAND_REPO_ISSUES, "…bugs.url matches");
  const chart = read("deploy/helm/exsiem/Chart.yaml");
  ok((chart.match(new RegExp(BRAND_REPO_URL.replace(/[/.]/g, "\\$&"), "g")) ?? []).length === 3,
    "the Helm chart's home, sources and maintainer URL all match");
  // EXSIEM_RELEASE_REPO defaults to the PUBLIC release repository, not to the
  // private source repository the other surfaces above name.
  ok(new RegExp(`^# EXSIEM_RELEASE_REPO=${BRAND_RELEASE_REPO_SLUG}$`, "m").test(read(".env.example")),
    ".env.example documents the canonical default (the public release repository)");
  const releaseRepoRow = read("docs/CONFIGURATION.md").split("\n").find((l) => l.startsWith("| `EXSIEM_RELEASE_REPO` |")) ?? "";
  ok(releaseRepoRow.split("|")[2]?.includes(`\`${BRAND_RELEASE_REPO_SLUG}\``),
    "docs/CONFIGURATION.md's EXSIEM_RELEASE_REPO default matches");
  for (const [name, mod] of [["etw-windows", "agent-addons/etw-windows/go.mod"], ["ebpf-linux", "agent-addons/ebpf-linux/go.mod"]] as const)
    ok(read(mod).startsWith(`module ${BRAND_REPO_URL.replace("https://", "")}/agent-addons/${name}\n`),
      `the ${name} add-on's module path is resolvable by go get`);
}

console.log(`\n  One repository slug: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log(`✅ ${BRAND_REPO_SLUG} is written in one place and nothing in the tree names another.`);
