/** ExSIEM — release regression test. */
/**
 * No link in the product leads into the private source repository. Help,
 * documentation and "report an issue" links go to the support site.
 *
 * BETA REPORT: "Support access page document and setup doc link gives you a
 * 404." The Support Access page (/license) linked "Documentation & setup
 * guide" to `${BRAND_REPO_URL}/wiki`; the Support page linked its two issue
 * buttons and "Documentation & Wiki" to the same repository's issues and wiki;
 * and the SCIM ServiceProviderConfig — a document an identity provider fetches
 * and shows to the administrator wiring up provisioning — pointed its
 * documentationUri at a /blob/ link into the tree. ExSIEM's repository is
 * PRIVATE during the beta (CLAUDE.md), so every one of those was a 404 for
 * anyone without access, and nothing could see it: the existing slug gate
 * checks that links name the RIGHT repository, not that a reader can open it.
 *
 * Now they use BRAND_SUPPORT_URL (shared/brand.ts), and a build without a
 * support site renders no such link at all rather than a dead one. This gate:
 *
 *   1. renders the two pages (server-side, with the real components and the
 *      real constant) and checks every href they produce;
 *   2. calls the real SCIM discovery builder;
 *   3. scans everything a user is shown — client/, server/, agent/ — for a
 *      link into the private repository, by constant or by literal URL, and
 *      proves the scan sees one when there is one.
 *
 * The support site is an external address, so there is no route table to
 * resolve it against here; its reachability is the owner's to keep. What this
 * holds is the direction: never into the private repository, never into the
 * public release repository (release files only, never docs), never empty.
 *
 * Run: npx tsx tests/help-links-reach-the-support-site.test.ts
 */
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, extname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";

process.env.SESSION_SECRET ||= "test-session-secret-at-least-32-chars-long";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const brand = await import("../shared/brand");
const { BRAND_SUPPORT_URL, BRAND_REPO_SLUG, BRAND_RELEASE_REPO_SLUG } = brand;
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
/** A URL into the private repository: its web pages, its raw files, its API. */
const INTO_PRIVATE = new RegExp(`(?:github\\.com|raw\\.githubusercontent\\.com|api\\.github\\.com/repos)/${esc(BRAND_REPO_SLUG)}(?![\\w.-])`, "i");
const INTO_RELEASE_REPO = new RegExp(`github\\.com/${esc(BRAND_RELEASE_REPO_SLUG)}(?![\\w.-])`, "i");
/** The constants that ARE the private repository, as a link or a label. */
const PRIVATE_CONSTANTS = /\bBRAND_REPO_(?:URL|WIKI|ISSUES|SLUG|API|OWNER|NAME)\b/;

console.log("\n=== 1. the support site is one constant, and it is not the repository ===");
{
  const src = readFileSync(join(ROOT, "shared/brand.ts"), "utf8");
  ok(/^export const BRAND_SUPPORT_URL: string = "[^"]*";$/m.test(src), "shared/brand.ts declares BRAND_SUPPORT_URL as one plain literal");
  ok(BRAND_SUPPORT_URL === "" || /^https:\/\/[^\s/]+/.test(BRAND_SUPPORT_URL), `it is empty (no support site in this build) or an https address  [${JSON.stringify(BRAND_SUPPORT_URL)}]`);
  ok(!INTO_PRIVATE.test(BRAND_SUPPORT_URL), "…never the private source repository (a 404 for every tester)");
  ok(!INTO_RELEASE_REPO.test(BRAND_SUPPORT_URL), "…and never the public release repository, which holds release files, never documentation");
  ok(!("BRAND_REPO_WIKI" in brand), "the wiki constant is gone — the wiki may not exist at all, and was private if it did");
}

console.log("\n=== 2. the pages, rendered: every href they produce ===");
{
  (globalThis as any).React = React;   // the pages compile with the classic JSX transform under tsx
  const { QueryClient, QueryClientProvider } = await import("@tanstack/react-query");
  const { Router } = await import("wouter");
  const { default: LicensePage } = await import("../client/src/pages/license");
  const { default: SupportPage } = await import("../client/src/pages/support");
  const render = (Page: any, path: string, seed: Array<[string, unknown]>) => {
    const qc = new QueryClient({ defaultOptions: { queries: { queryFn: async () => null, staleTime: Infinity, retry: false } } });
    for (const [key, data] of seed) qc.setQueryData([key], data);
    return renderToStaticMarkup(React.createElement(Router as any, { ssrPath: path },
      React.createElement(QueryClientProvider, { client: qc }, React.createElement(Page))));
  };
  const anchors = (html: string) => [...html.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/g)].map((m) => ({
    href: /\bhref="([^"]*)"/.exec(m[1])?.[1], text: m[2].replace(/<[^>]+>/g, "").trim(), testid: /data-testid="([^"]*)"/.exec(m[1])?.[1],
  }));
  const support = (tier: "community" | "registered") => ({ registered: tier === "registered", installId: "inst-1", tier,
    registeredAt: null, offline: false, phoneHomeEnabled: true });
  const pages: Array<[string, string]> = [
    ["Support Access (/license)", render(LicensePage, "/license", [["/api/license/status", { active: false }]])],
    ["Support Access, a grant active", render(LicensePage, "/license", [["/api/license/status", { active: true, company: "Acme", expiresAt: new Date(Date.now() + 3600e3).toISOString() }]])],
    ["Support (/support), community", render(SupportPage, "/support", [["/api/support/status", support("community")]])],
    ["Support (/support), registered", render(SupportPage, "/support", [["/api/support/status", support("registered")]])],
  ];
  for (const [name, html] of pages) {
    const links = anchors(html);
    ok(html.length > 500, `${name} renders  [${html.length} chars]`);
    const intoRepo = links.filter((a) => a.href && INTO_PRIVATE.test(a.href));
    ok(intoRepo.length === 0, `${name}: no link into the private repository${intoRepo.length ? ` — ${intoRepo.map((a) => `"${a.text}" → ${a.href}`).join(" | ")}` : ""}`);
    const dead = links.filter((a) => !a.href || a.href === "#");
    ok(dead.length === 0, `${name}: no dead link (empty href)${dead.length ? ` — ${dead.map((a) => a.text).join(", ")}` : ""}`);
    const help = links.filter((a) => /documentation|setup guide|wiki|issue|ticket/i.test(a.text));
    if (BRAND_SUPPORT_URL) {
      ok(help.length > 0 && help.every((a) => a.href === BRAND_SUPPORT_URL),
        `${name}: its help links go to the support site  [${help.map((a) => `"${a.text}" → ${a.href}`).join(" | ") || "none rendered"}]`);
    } else {
      ok(help.length === 0, `${name}: no support site in this build, so no help link is rendered — not a dead one  [${help.map((a) => a.text).join(", ") || "none"}]`);
    }
  }
  const lic = stripComments(readFileSync(join(ROOT, "client/src/pages/license.tsx"), "utf8"));
  ok(/\{BRAND_SUPPORT_URL \? \(/.test(lic) && /href=\{BRAND_SUPPORT_URL\}[\s\S]{0,300}Documentation &amp; setup guide/.test(lic),
    "the Support Access page's \"Documentation & setup guide\" is BRAND_SUPPORT_URL, shown only when there is one");
}

console.log("\n=== 3. the SCIM discovery document an identity provider shows its administrator ===");
{
  const { serviceProviderConfig } = await import("../server/scim");
  const spc: any = serviceProviderConfig("https://siem.example.test/scim/v2");
  ok(!INTO_PRIVATE.test(JSON.stringify(spc)), "ServiceProviderConfig names no URL into the private repository");
  ok(BRAND_SUPPORT_URL ? spc.documentationUri === BRAND_SUPPORT_URL : !("documentationUri" in spc),
    `documentationUri is the support site, or absent when there is none (it is OPTIONAL, RFC 7643 §5)  [${spc.documentationUri ?? "absent"}]`);
}

console.log("\n=== 4. nothing a user is shown links into the private repository ===");
{
  const TEXT = new Set([".ts", ".tsx", ".js", ".mjs", ".cjs", ".html", ".json", ".webmanifest", ".ps1", ".sh", ".py", ".txt"]);
  const walk = (dir: string, out: string[] = []): string[] => {
    if (!existsSync(dir)) return out;
    for (const n of readdirSync(dir)) {
      if (n === "node_modules" || n === "dist" || n.startsWith(".")) continue;
      const p = join(dir, n);
      if (statSync(p).isDirectory()) walk(p, out);
      else if (TEXT.has(extname(n)) && !/\.(test|spec)\.[cm]?[jt]sx?$/.test(n)) out.push(p);
    }
    return out;
  };
  const scanLine = (line: string) => INTO_PRIVATE.test(line) || PRIVATE_CONSTANTS.test(line);
  // The scan must be able to see a violation, or it passes by seeing nothing.
  ok(scanLine(`            href={BRAND_REPO_WIKI}`) && scanLine(`<a href="https://github.com/${BRAND_REPO_SLUG}/issues">`) &&
     scanLine(`documentationUri: \`\${BRAND_REPO_URL}/blob/main/docs/USER_MANAGEMENT_GUIDE.md\``) && scanLine(`curl https://raw.githubusercontent.com/${BRAND_REPO_SLUG.toLowerCase()}/main/install.sh`) &&
     !scanLine(`href={BRAND_SUPPORT_URL}`) && !scanLine(`https://github.com/${BRAND_RELEASE_REPO_SLUG}/releases/latest/download/latest.json`),
    "the scan recognises a link into the private repository — by constant, by literal, raw, any case — and nothing else");
  const files = [...walk(join(ROOT, "client")), ...walk(join(ROOT, "server")), ...walk(join(ROOT, "agent"))];
  const offenders: string[] = [];
  for (const f of files) {
    const raw = readFileSync(f, "utf8");
    if (!INTO_PRIVATE.test(raw) && !PRIVATE_CONSTANTS.test(raw)) continue;
    const code = /\.(ts|tsx|js|mjs|cjs)$/.test(f) ? stripComments(raw) : raw;
    code.split("\n").forEach((line, i) => { if (scanLine(line)) offenders.push(`${relative(ROOT, f)}:${i + 1} ${line.trim().slice(0, 90)}`); });
  }
  ok(files.length > 500, `${files.length} user-facing source files scanned (client/, server/, agent/)`);
  ok(offenders.length === 0, `no link into ${BRAND_REPO_SLUG} in anything the product shows${offenders.length ? ` — ${offenders.length}: ${offenders.slice(0, 6).join(" | ")}` : ""}`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} help-links-reach-the-support-site: ${passed} passed, ${failed} failed`);
if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
process.exit(0);
