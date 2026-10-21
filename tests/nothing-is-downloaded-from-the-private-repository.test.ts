/** ExSIEM — release regression test. */
/**
 * Nothing a build, an install or an update needs is downloaded from the
 * ExSIEM repository while it is private.
 *
 * ExSIEM is in private beta and `ExSIEM/ExSIEM-fixed` is a private repository:
 * its release assets, its releases API and raw.githubusercontent.com answer an
 * unauthenticated server 404. Three things reached for it anyway — the Windows
 * MSI fetch (run by install.sh and exsiem-update), the server's six-hourly
 * "newer version" check, and the README's `curl … | sudo bash` one-liner. They
 * stay in the code for after the beta, behind ONE switch,
 * BRAND_RELEASE_DOWNLOADS in shared/brand.ts, which is off now.
 *
 * WHEN THE BETA ENDS: flip that constant to true, change the first assertion
 * below to match, and turn the docs' "after the private beta" notes into the
 * primary instructions. Every other check here holds in both states.
 *
 * Run: npx tsx tests/nothing-is-downloaded-from-the-private-repository.test.ts
 */
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

process.env.SESSION_SECRET ||= "test-session-secret-at-least-32-chars-long";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
delete process.env.EXSIEM_RELEASE_DOWNLOADS;
delete process.env.EXSIEM_OFFLINE;

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const { BRAND_RELEASE_DOWNLOADS, BRAND_REPO_API, BRAND_REPO_SLUG } = await import("../shared/brand");
const { releaseDownloadsEnabled, PRIVATE_BETA_UPDATE_NOTE } = await import("../server/lib/releaseDownloads");

const work = mkdtempSync(join(tmpdir(), "exsiem-private-repo-"));
try {
  // ───────────────────────── 1. one switch, off during the beta
  console.log("\n1. one switch, off while the repository is private");
  ok(BRAND_RELEASE_DOWNLOADS === false,
    "BRAND_RELEASE_DOWNLOADS is false during the private beta (flip it — and this line — when the repository goes public)");
  ok(releaseDownloadsEnabled({}) === BRAND_RELEASE_DOWNLOADS, "unset, a server follows the build");
  ok(releaseDownloadsEnabled({ EXSIEM_RELEASE_DOWNLOADS: "on" }) && releaseDownloadsEnabled({ EXSIEM_RELEASE_DOWNLOADS: "TRUE" }) &&
     !releaseDownloadsEnabled({ EXSIEM_RELEASE_DOWNLOADS: "off" }) && !releaseDownloadsEnabled({ EXSIEM_RELEASE_DOWNLOADS: "0" }),
    "EXSIEM_RELEASE_DOWNLOADS=on|off overrides it for one server");
  ok(/^export const BRAND_RELEASE_DOWNLOADS = (true|false);$/m.test(read("shared/brand.ts")),
    "the constant is a bare literal on one line — tools/fetch-agent-msi.sh reads it with sed before any build exists");

  // ───────────────────────── 2. the MSI fetch makes no request
  console.log("\n2. tools/fetch-agent-msi.sh makes no network request while the switch is off");
  {
    // Every network tool the script could use, replaced by one that records
    // that it ran. Silence in the log is the claim.
    const bin = join(work, "bin"); mkdirSync(bin);
    const netLog = join(work, "net.log");
    for (const tool of ["curl", "wget", "git"]) {
      writeFileSync(join(bin, tool), `#!/bin/sh\necho "${tool} $*" >> "${netLog}"\nexit 1\n`);
      chmodSync(join(bin, tool), 0o755);
    }
    const run = (args: string[], extra: Record<string, string> = {}) => {
      if (existsSync(netLog)) rmSync(netLog);
      const env: Record<string, string> = {};
      for (const [k, v] of Object.entries(process.env)) if (v !== undefined && !/^(EXSIEM_|GITHUB_TOKEN|GIT_)/.test(k)) env[k] = v;
      const r = spawnSync("bash", [join(ROOT, "tools", "fetch-agent-msi.sh"), ...args], {
        encoding: "utf8",
        env: { ...env, PATH: `${bin}:${process.env.PATH}`, EXSIEM_AGENT_DIST_DIR: join(work, "dist"), ...extra },
      });
      return { code: r.status, out: `${r.stdout}${r.stderr}`, net: existsSync(netLog) ? readFileSync(netLog, "utf8") : "" };
    };
    const off = run([]);
    ok(off.code === 3, `with the switch off it exits 3 — "skipped", which install.sh and exsiem-update report as such (exit ${off.code})`);
    ok(off.net === "", `…having run NO network tool (${off.net.trim() || "none ran"})`);
    ok(/private beta/.test(off.out) && /--from/.test(off.out) && /ExSIEMAgent\.exe/.test(off.out),
      `…and says why, what to use instead, and how to cache a package you have (${off.out.trim().split("\n")[0]})`);
    const upper = run([], { EXSIEM_RELEASE_DOWNLOADS: "OFF" });
    ok(upper.code === 3 && upper.net === "", "an explicit OFF (any case) is the same");
    const on = run([], { EXSIEM_RELEASE_DOWNLOADS: "on" });
    ok(on.code !== 3 && on.net !== "", `EXSIEM_RELEASE_DOWNLOADS=on DOES reach for the release — so the switch is what stopped it above (${on.net.trim().split("\n")[0] || "nothing ran"})`);

    const msi = join(work, "given.msi");
    writeFileSync(msi, Buffer.concat([Buffer.from("d0cf11e0a1b11ae1", "hex"), Buffer.alloc(4096)]));
    const from = run(["--from", msi], { EXSIEM_MSI_ALLOW_UNVERIFIED: "yes-i-am-developing-exsiem" });
    ok(from.net === "" && from.code === 0 && existsSync(join(work, "dist")) && readdirSync(join(work, "dist")).some((f) => f.endsWith(".msi")),
      `--from (a package you were given) still works with the switch off, and downloads nothing (exit ${from.code})`);
  }

  // ───────────────────────── 3. install.sh and exsiem-update report a skip as a skip
  console.log("\n3. install.sh and exsiem-update treat 'skipped' as skipped");
  {
    const sh = read("install.sh");
    ok(spawnSync("bash", ["-n", join(ROOT, "install.sh")]).status === 0, "install.sh still parses");
    const installSite = /\|\| _msi_rc=\$\?\s*\n\s*case "\$_msi_rc" in[\s\S]{0,300}3\) print_status "Windows agent MSI skipped during the private beta/.test(sh);
    const updateSite = /\|\| _msi_rc=\$\?\s*\n\s*case "\$_msi_rc" in[\s\S]{0,200}3\) log "Windows agent MSI skipped during the private beta/.test(sh);
    ok(installSite, "install time: exit 3 is a status line, not a warning about a failed download");
    ok(updateSite, "exsiem-update: the same");
    ok((sh.match(/EXSIEM_RELEASE_DOWNLOADS="\$\{EXSIEM_RELEASE_DOWNLOADS:-\}"|EXSIEM_RELEASE_DOWNLOADS="\$_release_dl"/g) || []).length === 2,
      "both pass a per-server override through sudo (exsiem-update also reads it from .env)");
    ok(!/Caching the Windows agent MSI from the GitHub Release/.test(sh), "the install no longer announces a download it will not make");
  }

  // ───────────────────────── 4. the version check asks GitHub nothing
  console.log("\n4. the Update Center's version check asks GitHub nothing during the beta");
  {
    const realFetch = globalThis.fetch;
    const asked: string[] = [];
    globalThis.fetch = (async (url: any) => { asked.push(String(url)); return new Response("Not Found", { status: 404 }); }) as typeof fetch;
    try {
      const { checkForUpdates } = await import("../server/updateService");
      const st = await checkForUpdates();
      ok(asked.length === 0, `no request was made (${asked.join(", ") || "none"})`);
      ok(st.note === PRIVATE_BETA_UPDATE_NOTE && /private beta/.test(st.note ?? "") && /exsiem-update --source/.test(st.note ?? ""),
        "…and the status says why, and how to update from a clone");
      ok(st.updateAvailable === false && st.latestVersion === null, "…claiming no version it did not check");
      process.env.EXSIEM_RELEASE_DOWNLOADS = "on";
      await checkForUpdates();
      ok(asked.includes(`${BRAND_REPO_API}/releases/latest`), `with the switch on it does ask ${BRAND_REPO_API}/releases/latest — the check is kept for after the beta`);
    } finally {
      globalThis.fetch = realFetch;
      delete process.env.EXSIEM_RELEASE_DOWNLOADS;
    }
    const page = read("client/src/pages/update-center.tsx");
    const noteAt = page.indexOf("updateStatus?.note ?"), uncheckedAt = page.indexOf("!updateStatus?.latestVersion ?"), latestAt = page.indexOf("You are on the latest version");
    ok(noteAt > 0 && uncheckedAt > noteAt && latestAt > uncheckedAt,
      "the page shows the note, or 'could not check', before it would ever say 'You are on the latest version'");
  }

  // ───────────────────────── 5. the Agents page does not send anyone to a 404
  console.log("\n5. the MSI messages point at what works during the beta");
  {
    process.env.EXSIEM_AGENT_DIST_DIR = join(work, "empty-dist"); mkdirSync(process.env.EXSIEM_AGENT_DIST_DIR);
    const { windowsMsiCapability } = await import("../server/agentMsi");
    const cap = windowsMsiCapability();
    ok(/private beta/.test(cap.reason ?? "") && /\.exe/.test(cap.reason ?? "") && !/Run `bash tools\/fetch-agent-msi\.sh` \(or/.test(cap.reason ?? ""),
      `with no MSI cached, the reason names the beta and the .exe, not a fetch that would 404 (${cap.reason})`);
    process.env.EXSIEM_RELEASE_DOWNLOADS = "on";
    ok(/Run `bash tools\/fetch-agent-msi\.sh`/.test(windowsMsiCapability().reason ?? ""), "…and the fetch instruction returns when downloads are on");
    delete process.env.EXSIEM_RELEASE_DOWNLOADS;
    delete process.env.EXSIEM_AGENT_DIST_DIR;
  }

  // ───────────────────────── 6. nothing new reaches for the repository unswitched
  console.log("\n6. every download from this repository consults the switch (a new one must too)");
  {
    const walk = (dir: string, out: string[] = []): string[] => {
      for (const n of readdirSync(dir)) {
        if (n === "node_modules" || n.startsWith(".")) continue;
        const p = join(dir, n);
        if (statSync(p).isDirectory()) walk(p, out); else out.push(p);
      }
      return out;
    };
    const slugRe = new RegExp(BRAND_REPO_SLUG.replace("/", "\\/"));
    const offenders: string[] = [];
    // Server code: anything using the repository's API root.
    for (const f of walk(join(ROOT, "server")).filter((p) => p.endsWith(".ts"))) {
      const src = readFileSync(f, "utf8");
      if (/\bBRAND_REPO_API\b/.test(src) && !/releaseDownloadsEnabled\(/.test(src)) offenders.push(relative(ROOT, f));
    }
    // Shell tooling: anything downloading a release of THIS repository.
    for (const f of [...walk(join(ROOT, "tools")), ...walk(join(ROOT, "scripts"))].filter((p) => p.endsWith(".sh"))) {
      const src = readFileSync(f, "utf8");
      const downloadsRelease = /releases\/download|api\.github\.com\/repos/.test(src) && (slugRe.test(src) || /RELEASE_REPO|BRAND_REPO_(OWNER|NAME)/.test(src));
      if (downloadsRelease && !/BRAND_RELEASE_DOWNLOADS/.test(src)) offenders.push(relative(ROOT, f));
    }
    ok(offenders.length === 0, `server code using BRAND_REPO_API, and scripts downloading this repository's releases, all consult the switch (${offenders.join(", ") || "none unswitched"})`);
  }

  // ───────────────────────── 7. the documents say how to install now
  console.log("\n7. the install documents lead with what works while the repository is private");
  {
    const readme = read("README.md");
    const quick = readme.slice(readme.indexOf("## Quick Start"), readme.indexOf("## Quick Start") + 3000);
    const firstBlock = /```bash\n([\s\S]*?)```/.exec(quick)?.[1] ?? "";
    ok(/git clone https:\/\/github\.com\/ExSIEM\/ExSIEM-fixed\.git/.test(firstBlock) && /sudo bash install\.sh/.test(firstBlock) && !/raw\.githubusercontent/.test(firstBlock),
      "README's Quick Start leads with a clone and install.sh from it, not the one-liner");
    for (const doc of ["README.md", "DEPLOYMENT.md", "GETTING_STARTED.md", "docs/DEPLOYMENT.md", "docs/UBUNTU_DEPLOYMENT.md"]) {
      const lines = read(doc).split("\n");
      const bad = lines.map((l, i) => ({ l, i })).filter(({ l, i }) =>
        /raw\.githubusercontent\.com\/ExSIEM\/ExSIEM-fixed/.test(l) &&
        !/after the private beta/i.test(lines.slice(Math.max(0, i - 4), i + 1).join("\n")));
      ok(bad.length === 0, `${doc}: every raw.githubusercontent.com install line is marked "after the private beta" (${bad.map((b) => b.i + 1).join(", ") || "all marked"})`);
    }
    ok(/\| `EXSIEM_RELEASE_DOWNLOADS` \|/.test(read("docs/CONFIGURATION.md")), "docs/CONFIGURATION.md documents EXSIEM_RELEASE_DOWNLOADS");
    ok(/^# EXSIEM_RELEASE_DOWNLOADS=off$/m.test(read(".env.example")), ".env.example offers it");
    ok(/## The repository is private until the beta ends/.test(read("CLAUDE.md")) && /BRAND_RELEASE_DOWNLOADS/.test(read("CLAUDE.md")),
      "CLAUDE.md carries the rule, so the next session does not rebuild a dependency on the private repository");
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} nothing-is-downloaded-from-the-private-repository: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`   - ${f}`); process.exit(1); }
process.exit(0);
