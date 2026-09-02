/**
 * The visual foundation is real, not aspirational.
 *
 * index.css spent its whole life REQUESTING Inter and JetBrains Mono while
 * nothing shipped them — every install rendered in system-ui and the CSS's
 * font-feature-settings were no-ops. The brand theme-color was #dc2626 (red)
 * against a cornflower-blue accent. This gate pins the foundation pieces of
 * the visual modernization as they land, wave by wave:
 *
 *   Part 1 (this file's first sections): fonts are actually shipped — the
 *   fontsource packages are declared in BOTH lockfile-bearing manifests,
 *   imported in main.tsx before index.css, and lead every font stack; the
 *   theme-color meta and manifest agree with the dark canvas.
 *
 * Later waves extend this file: shell tokenization (no [#hex] in AppShell),
 * centralized chart palettes, migrated-page cleanliness, and the
 * hardcoded-color ratchet.
 *
 * Usage: npx tsx tests/ui-theme-foundation.test.ts
 */
import { readFileSync, existsSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

console.log("\n=== fonts are shipped, not merely requested ===");
{
  const pkg = JSON.parse(read("package.json"));
  ok(!!pkg.dependencies["@fontsource-variable/inter"], "package.json declares @fontsource-variable/inter");
  ok(!!pkg.dependencies["@fontsource-variable/jetbrains-mono"], "package.json declares @fontsource-variable/jetbrains-mono");

  const lock = JSON.parse(read("package-lock.json"));
  ok(!!lock.packages?.["node_modules/@fontsource-variable/inter"], "package-lock.json resolves the Inter package");
  const pnpmLock = read("pnpm-lock.yaml");
  ok(pnpmLock.includes("@fontsource-variable/inter") && pnpmLock.includes("@fontsource-variable/jetbrains-mono"),
    "pnpm-lock.yaml resolves both font packages (both package managers must work)");

  const main = read("client/src/main.tsx");
  const interIdx = main.indexOf('import "@fontsource-variable/inter"');
  const monoIdx = main.indexOf('import "@fontsource-variable/jetbrains-mono"');
  const cssIdx = main.indexOf('import "./index.css"');
  ok(interIdx !== -1 && monoIdx !== -1, "main.tsx imports both variable fonts");
  ok(cssIdx !== -1 && interIdx < cssIdx && monoIdx < cssIdx,
    "font imports precede index.css so @font-face lands before the rules that use it");

  const twSrc = read("tailwind.config.ts");
  ok(/fontFamily:\s*{\s*[^}]*sans:\s*\['"Inter Variable"'/.test(twSrc),
    "tailwind fontFamily.sans leads with Inter Variable");
  ok(/mono:\s*\['"JetBrains Mono Variable"'/.test(twSrc),
    "tailwind fontFamily.mono leads with JetBrains Mono Variable");

  const css = read("client/src/index.css");
  const bodyStack = /font-family:\s*'Inter Variable',\s*'Inter'/.test(css);
  const monoStack = /font-family:\s*'JetBrains Mono Variable',\s*'JetBrains Mono'/.test(css);
  ok(bodyStack, "index.css body stack leads with Inter Variable");
  ok(monoStack, "index.css .font-data stack leads with JetBrains Mono Variable");
  ok(existsSync(join(ROOT, "node_modules/@fontsource-variable/inter/index.css")),
    "the Inter package is actually installed (woff2 payload present)");
}

console.log("\n=== the app shell runs on tokens, not literal hex ===");
{
  // The --sidebar-* token group was dead code for its whole life: defined in
  // index.css, wired into tailwind, and never used — the shell hardcoded
  // bg-[#080d1c] instead. Tokenizing the shell is what makes "recolor the app
  // from index.css" true for STRUCTURE (surfaces/elevation), not just hue.
  for (const f of ["client/src/components/AppShell.tsx", "client/src/components/SIEMNavigation.tsx"]) {
    const src = read(f);
    const hex = src.match(/\[#[0-9a-fA-F]{3,8}\]/g) ?? [];
    ok(hex.length === 0, `${f.split("/").pop()} contains no arbitrary [#hex] classes${hex.length ? `  [${hex.slice(0, 3).join(", ")}]` : ""}`);
    ok(!/\bbg-white\b/.test(src), `${f.split("/").pop()} contains no bg-white`);
  }
  const shell = read("client/src/components/AppShell.tsx");
  ok(shell.includes("bg-sidebar") && shell.includes("border-sidebar-border"),
    "AppShell actually uses the sidebar token group (bg-sidebar / border-sidebar-border)");
  // Self-defense: tests/dashboard-section-nav.test.ts pins this exact source
  // expression — a tokenization sweep must never rewrite it.
  ok(shell.includes('sectionFolded && containsActive ? "text-sky-400"'),
    "the folded-active nav expression pinned by dashboard-section-nav is intact");
  const css = read("client/src/index.css");
  ok(/--sidebar-background:\s*225 56% 7%/.test(css),
    "sidebar tokens match the shell's long-standing #080d1c look (tokenization was a visual no-op)");
  ok(/--success:/.test(css) && read("tailwind.config.ts").includes('success: {'),
    "a --success token pair exists and is wired into tailwind (the untokenized greens are retired)");
  const leaks = css.match(/hsl\(145 70% \d+%/g) ?? [];
  ok(leaks.length === 0, `index.css utilities carry no hardcoded success-green HSL${leaks.length ? `  [${leaks.length} left]` : ""}`);
}

console.log("\n=== the home page cannot flex-crush the Live EPS widget ===");
{
  // Regression: home.tsx pins itself to viewport height, and LiveEpsWidget's
  // Card is overflow-hidden — a flex child with non-visible overflow has an
  // automatic minimum size of ZERO, so on short viewports the card absorbed
  // the column's entire height shortfall (measured 60px tall against 253px of
  // content: header visible, everything below clipped) while its plain-div
  // siblings kept their intrinsic heights.
  const home = read("client/src/pages/home.tsx");
  const col = /className="flex flex-col gap-4 min-h-0 overflow-y-auto"/.test(home);
  ok(col, "the right column scrolls on short viewports (overflow-y-auto) instead of crushing children");
  const wrapped = /<div className="shrink-0">\s*<LiveEpsWidget \/>/.test(home);
  ok(wrapped, "LiveEpsWidget is wrapped in shrink-0 so its zero min-height Card cannot be crushed");
}

console.log("\n=== brand meta agrees with the dark canvas ===");
{
  const html = read("client/index.html");
  ok(/<meta name="theme-color" content="#070b14"\s*\/>/.test(html),
    "index.html theme-color is the dark canvas #070b14 (was #dc2626 red, contradicting the blue accent)");
  const manifest = JSON.parse(read("client/public/manifest.json"));
  ok(manifest.theme_color === "#070b14", "manifest.json theme_color agrees");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ui-theme-foundation: ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
process.exit(failed === 0 ? 0 : 1);
