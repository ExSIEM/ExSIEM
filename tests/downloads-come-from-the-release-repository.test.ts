/** ExSIEM — release regression test. */
/**
 * What a server downloads comes from the PUBLIC release repository, which holds
 * release files and never source — never from the source repository's releases
 * or API.
 *
 * This began in the private beta, when the source repository's release assets,
 * releases API and raw.githubusercontent.com answered an unauthenticated server
 * 404. The beta is over and the source repository is public, so installs and
 * server updates come from it (a clone, the `curl … | sudo bash` one-liner,
 * `exsiem-update` cloning main). Downloads did not move:
 *
 *   - release.yml copies an ALLOW-LIST of release files (the signed MSI, the
 *     signed add-ons) and writes latest.json to the public release repository
 *     (publish-public-release.yml), named once in shared/brand.ts;
 *   - the MSI fetch and the version check read from there, with no token, and
 *     treat "nothing published yet" as a state rather than a fault;
 *   - the documents no longer describe a private beta (section 8).
 *
 * Every check below runs the real code where it can: the fetch script with
 * curl/wget/git replaced by recorders, checkForUpdates with fetch stubbed, and
 * the publish workflow's own step scripts with a stub `gh`.
 *
 * Run: npx tsx tests/downloads-come-from-the-release-repository.test.ts
 */
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { load as loadYaml } from "js-yaml";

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

const brand = await import("../shared/brand");
const { BRAND_RELEASE_DOWNLOADS, BRAND_REPO_SLUG, BRAND_RELEASE_REPO_SLUG, BRAND_RELEASE_REPO_URL } = brand;
const rd = await import("../server/lib/releaseDownloads");

const work = mkdtempSync(join(tmpdir(), "exsiem-release-repo-"));
try {
  // ───────────────────────── 1. two repositories, one downloadable
  console.log("\n1. the source repository and the public release repository are two things");
  ok(BRAND_RELEASE_REPO_SLUG.toLowerCase() !== BRAND_REPO_SLUG.toLowerCase(),
    `downloads come from ${BRAND_RELEASE_REPO_SLUG}, never from the source repository ${BRAND_REPO_SLUG}`);
  ok(BRAND_RELEASE_DOWNLOADS === true, "release downloads are on by default — the public repository holds only release files");
  ok(rd.releaseDownloadsEnabled({}) && !rd.releaseDownloadsEnabled({ EXSIEM_RELEASE_DOWNLOADS: "off" }) && rd.releaseDownloadsEnabled({ EXSIEM_RELEASE_DOWNLOADS: "ON" }),
    "EXSIEM_RELEASE_DOWNLOADS=on|off overrides it for one server (air-gapped, or a policy)");
  ok(rd.releaseFileUrl("latest.json") === `${BRAND_RELEASE_REPO_URL}/releases/latest/download/latest.json` &&
     rd.releaseFileUrl("ExSIEMAgent-1.29.7.msi", "v2.1.0") === `${BRAND_RELEASE_REPO_URL}/releases/download/v2.1.0/ExSIEMAgent-1.29.7.msi`,
    "release file URLs are built on the public repository");
  ok(/^export const BRAND_RELEASE_DOWNLOADS = (true|false);$/m.test(read("shared/brand.ts")) &&
     /^export const BRAND_RELEASE_REPO_OWNER = "[^"]+";$/m.test(read("shared/brand.ts")) &&
     /^export const BRAND_RELEASE_REPO_NAME = "[^"]+";$/m.test(read("shared/brand.ts")),
    "the switch and the repository are plain one-line literals — the fetch script and the workflow read them with sed");

  // ───────────────────────── 2. the MSI fetch
  console.log("\n2. tools/fetch-agent-msi.sh asks the public repository only, and 'not published yet' is a skip");
  {
    const bin = join(work, "bin"); mkdirSync(bin);
    const netLog = join(work, "net.log");
    // Every network tool, replaced by one that records it. The status-code
    // probe (`-w %{http_code}`) answers 404, as GitHub does for a release
    // asset that no release carries; every download fails.
    writeFileSync(join(bin, "curl"), `#!/bin/sh\necho "curl $*" >> "${netLog}"\nfor a in "$@"; do [ "$a" = "-w" ] && { printf 404; exit 0; }; done\nexit 22\n`);
    writeFileSync(join(bin, "wget"), `#!/bin/sh\necho "wget $*" >> "${netLog}"\nexit 8\n`);
    writeFileSync(join(bin, "git"), `#!/bin/sh\necho "git $*" >> "${netLog}"\nexit 1\n`);
    for (const t of ["curl", "wget", "git"]) chmodSync(join(bin, t), 0o755);
    const run = (args: string[], extra: Record<string, string> = {}) => {
      if (existsSync(netLog)) rmSync(netLog);
      const env: Record<string, string> = {};
      for (const [k, v] of Object.entries(process.env)) if (v !== undefined && !/^(EXSIEM_|GITHUB_TOKEN|GIT_)/.test(k)) env[k] = v;
      const r = spawnSync("bash", [join(ROOT, "tools", "fetch-agent-msi.sh"), ...args], {
        encoding: "utf8", env: { ...env, PATH: `${bin}:${process.env.PATH}`, EXSIEM_AGENT_DIST_DIR: join(work, "dist"), ...extra },
      });
      return { code: r.status, out: `${r.stdout}${r.stderr}`, net: existsSync(netLog) ? readFileSync(netLog, "utf8") : "" };
    };
    const def = run([]);
    const urls = def.net.split("\n").map((l) => /https?:\/\/\S+/.exec(l)?.[0]).filter(Boolean) as string[];
    ok(urls.length > 0 && urls.every((u) => u.includes(`/${BRAND_RELEASE_REPO_SLUG}/`)),
      `every request goes to the public release repository (${urls.length} request(s): ${[...new Set(urls.map((u) => u.split("/").slice(3, 5).join("/")))].join(", ") || "none"})`);
    ok(!def.net.toLowerCase().includes(BRAND_REPO_SLUG.toLowerCase()), `…and NONE to the source repository ${BRAND_REPO_SLUG}`);
    ok(def.code === 4 && /Not published yet/.test(def.out) && /ExSIEMAgent\.exe/.test(def.out),
      `a release that does not carry the MSI yet is exit 4, "not published yet" — not a failure (exit ${def.code}: ${def.out.trim().split("\n")[0]})`);
    const withCred = run([], { GITHUB_TOKEN: "ghp_this-hosts-clone-credential" });
    ok(withCred.code === 4 && !/Authorization|ghp_this-hosts/.test(withCred.net) && !/^git /m.test(withCred.net),
      "a host that holds a GitHub credential sends it nowhere — the public repository needs none, and the git credential store is not even asked");
    const mirror = run([], { GITHUB_TOKEN: "ghp_mirror", EXSIEM_RELEASE_REPO: "Example/private-mirror" });
    ok(/Authorization: Bearer ghp_mirror/.test(mirror.net) && /api\.github\.com\/repos\/Example\/private-mirror/.test(mirror.net) && mirror.code !== 4,
      "…while a private mirror (EXSIEM_RELEASE_REPO) still gets the authenticated path, and a 404 there is not called 'not published'");
    const off = run([], { EXSIEM_RELEASE_DOWNLOADS: "off" });
    ok(off.code === 3 && off.net === "", `EXSIEM_RELEASE_DOWNLOADS=off: exit 3 and NO network tool ran (exit ${off.code}; ${off.net.trim() || "none ran"})`);
    const msi = join(work, "given.msi");
    writeFileSync(msi, Buffer.concat([Buffer.from("d0cf11e0a1b11ae1", "hex"), Buffer.alloc(4096)]));
    const from = run(["--from", msi], { EXSIEM_MSI_ALLOW_UNVERIFIED: "yes-i-am-developing-exsiem" });
    ok(from.net === "" && from.code === 0 && readdirSync(join(work, "dist")).some((f) => f.endsWith(".msi")),
      `--from (a package you were given) works and downloads nothing (exit ${from.code})`);
  }

  // ───────────────────────── 3. install.sh and exsiem-update
  console.log("\n3. install.sh and exsiem-update report 'switched off' and 'not published yet' as skips");
  {
    const sh = read("install.sh");
    ok(spawnSync("bash", ["-n", join(ROOT, "install.sh")]).status === 0, "install.sh still parses");
    ok(/3\) print_status "Windows agent MSI skipped/.test(sh) && /4\) print_status "Windows agent MSI not published yet/.test(sh),
      "install time: exits 3 and 4 are status lines, not warnings about a failed download");
    ok(/3\) log "Windows agent MSI skipped/.test(sh) && /4\) log "Windows agent MSI not published yet/.test(sh), "exsiem-update: the same");
  }

  // ───────────────────────── 4. the version check
  console.log("\n4. the Update Center reads latest.json from the public repository");
  {
    const realFetch = globalThis.fetch;
    const asked: string[] = [];
    let answer: () => Response = () => new Response("Not Found", { status: 404 });
    globalThis.fetch = (async (url: any) => { asked.push(String(url)); return answer(); }) as typeof fetch;
    try {
      const { checkForUpdates } = await import("../server/updateService");
      const nothing = await checkForUpdates();
      ok(asked.length === 1 && asked[0] === `${BRAND_RELEASE_REPO_URL}/releases/latest/download/latest.json`,
        `it asks the public repository's newest release for latest.json (${asked.join(", ")})`);
      ok(!asked.some((u) => u.toLowerCase().includes(BRAND_REPO_SLUG.toLowerCase())), "…and never the source repository");
      ok(nothing.note === rd.NOT_PUBLISHED_NOTE && nothing.latestVersion === null && !nothing.updateAvailable,
        "nothing published yet: said as a state, with no version claimed");

      const current = read("VERSION").trim();
      const [maj] = current.split(".");
      const newer = `${Number(maj) + 1}.0.0`;
      answer = () => new Response(JSON.stringify({ version: newer, tag: `v${newer}`, notes: "ExSIEM x.", releaseUrl: `${BRAND_RELEASE_REPO_URL}/releases/tag/v${newer}` }), { status: 200 });
      const upd = await checkForUpdates();
      ok(upd.updateAvailable && upd.latestVersion === newer && upd.releaseUrl === `${BRAND_RELEASE_REPO_URL}/releases/tag/v${newer}`,
        `a newer version in latest.json is an update (${current} → ${upd.latestVersion})`);
      const note = upd.note ?? "";
      ok(upd.note === rd.UPDATE_AVAILABLE_NOTE && /Update Now/.test(note) && /exsiem-update --source/.test(note) &&
         !/private|beta/i.test(note),
        `…with how to take it: Update Now, or --source on a host that cannot reach GitHub — and no talk of a private beta (${note})`);

      answer = () => new Response(JSON.stringify({ version: newer, tag: "v0.0.1" }), { status: 200 });
      ok(!(await checkForUpdates()).updateAvailable, "a manifest whose tag disagrees with its version is refused, not half-read");
      answer = () => new Response(JSON.stringify({ version: newer, tag: `v${newer}`, releaseUrl: "https://evil.example/x" }), { status: 200 });
      ok((await checkForUpdates()).releaseUrl === null, "…and a release link that leaves the public repository is dropped");

      asked.length = 0;
      process.env.EXSIEM_RELEASE_DOWNLOADS = "off";
      const off = await checkForUpdates();
      ok(asked.length === 0 && off.note === rd.RELEASE_DOWNLOADS_OFF_NOTE, "switched off on this server: no request at all, and it says so");
    } finally {
      globalThis.fetch = realFetch;
      delete process.env.EXSIEM_RELEASE_DOWNLOADS;
    }
    const page = read("client/src/pages/update-center.tsx");
    ok(page.indexOf("updateStatus?.note ?") > 0 && page.indexOf("!updateStatus?.latestVersion ?") > page.indexOf("updateStatus?.note ?") &&
       page.indexOf("You are on the latest version") > page.indexOf("!updateStatus?.latestVersion ?") && /data-testid="text-update-how"/.test(page),
      "the page shows the note beside Update Now, and says 'latest' only after a real check");
  }

  // ───────────────────────── 5. the Agents page
  console.log("\n5. the MSI message names where it comes from");
  {
    process.env.EXSIEM_AGENT_DIST_DIR = join(work, "empty-dist"); mkdirSync(process.env.EXSIEM_AGENT_DIST_DIR);
    const { windowsMsiCapability } = await import("../server/agentMsi");
    const reason = windowsMsiCapability().reason ?? "";
    ok(reason.includes(BRAND_RELEASE_REPO_SLUG) && /signs it/.test(reason) && /\.exe/.test(reason),
      `no MSI cached: it names the public repository, that it appears once CI signs it, and the .exe meanwhile (${reason})`);
    delete process.env.EXSIEM_AGENT_DIST_DIR;
  }

  // ───────────────────────── 6. the publisher, run with a stub gh
  console.log("\n6. publish-public-release.yml copies an allow-list, writes only to the public repository");
  {
    const wf: any = loadYaml(read(".github/workflows/publish-public-release.yml"));
    const steps: any[] = wf.jobs.publish.steps;
    const stepRun = (prefix: string) => String(steps.find((s) => String(s.name ?? "").startsWith(prefix))?.run ?? "");
    const ghLog = join(work, "gh.log");
    const ghBin = join(work, "ghbin"); mkdirSync(ghBin);
    // A gh that answers like a release with these assets, records every call,
    // and "downloads" by writing the named file.
    const msiBody = "signed msi bytes";
    const msiSha = createHash("sha256").update(msiBody).digest("hex");
    writeFileSync(join(ghBin, "gh"), `#!/usr/bin/env bash
echo "GH_TOKEN=\${GH_TOKEN:-} gh $*" >> "${ghLog}"
case "$1 $2" in
  "release view")
    if [[ " $* " == *" --json assets "* ]]; then
      if [[ " $* " == *" --repo $PUBLIC_REPO "* ]]; then printf '%s\\n' latest.json ExSIEMAgent-1.29.7.msi ExSIEMAgent-1.29.7.msi.sha256 exsiem-ktel-ebpf-linux-amd64 SHA256SUMS; exit 0; fi
      printf '%s\\n' ExSIEMAgent-1.29.7.msi ExSIEMAgent-1.29.7.msi.sha256 exsiem-ktel-ebpf-linux-amd64 SHA256SUMS SHA256SUMS.sig SHA256SUMS.pem addons-manifest.json addons-manifest.json.sig addons-manifest.json.pem source-code.tar.gz private-notes.md .env
      exit 0
    fi
    [[ " $* " == *" --repo $PUBLIC_REPO "* ]] && exit \${PUBLIC_HAS_RELEASE:-1}
    exit 0 ;;
  "release download")
    while [ $# -gt 0 ]; do case "$1" in --dir) d="$2"; shift 2 ;; --pattern) p="$2"; shift 2 ;; *) shift ;; esac; done
    case "$p" in
      ExSIEMAgent-1.29.7.msi) printf '%s' "${msiBody}" > "$d/$p" ;;
      ExSIEMAgent-1.29.7.msi.sha256) printf '%s  ExSIEMAgent-1.29.7.msi' "\${SIDECAR:-${msiSha}}" > "$d/$p" ;;
      # The add-on bundle is mandatory before latest.json (2.1402.0 RG-07), and
      # each sidecar must match SHA256SUMS: every other file here is "x".
      SHA256SUMS) printf '%s  exsiem-ktel-ebpf-linux-amd64\\n' "${createHash("sha256").update("x").digest("hex")}" > "$d/$p" ;;
      *) printf 'x' > "$d/$p" ;;
    esac
    exit 0 ;;
  "release list") printf '%s\\n' \${PUBLIC_TAGS:-v1.0.0} ; exit 0 ;;
  "api repos/"*) echo main; exit 0 ;;
esac
exit 0
`);
    chmodSync(join(ghBin, "gh"), 0o755);
    const runStep = (script: string, cwd: string, env: Record<string, string>) => {
      const f = join(work, `step-${Math.random().toString(36).slice(2)}.sh`);
      writeFileSync(f, script);
      return spawnSync("bash", [f], { cwd, encoding: "utf8", env: { ...process.env, PATH: `${ghBin}:${process.env.PATH}`, ...env } });
    };
    const ws = join(work, "ws"); mkdirSync(join(ws, "server"), { recursive: true }); mkdirSync(join(ws, "shared"));
    writeFileSync(join(ws, "server", "agentInstaller.ts"), read("server/agentInstaller.ts"));
    writeFileSync(join(ws, "shared", "brand.ts"), read("shared/brand.ts"));
    writeFileSync(join(ws, "CHANGELOG.md"), "## [9.9.9] - 2026-10-21\n\n- secret details of a fix\n");
    const base = { RELEASE_TAG: "v9.9.9", GITHUB_REPOSITORY: "Private/Repo", GITHUB_OUTPUT: join(work, "out.txt"), GITHUB_STEP_SUMMARY: join(work, "sum.md") };

    const tokenStep = (token: string) => {
      writeFileSync(base.GITHUB_OUTPUT, "");
      const r = runStep(stepRun("Is the public repository's token configured"), ws, { ...base, PUBLIC_TOKEN: token });
      return { r, out: readFileSync(base.GITHUB_OUTPUT, "utf8") };
    };
    const noToken = tokenStep("");
    ok(noToken.r.status === 0 && /enabled=false/.test(noToken.out) && /EXSIEM_RELEASES_TOKEN is not set/.test(noToken.r.stdout),
      "no EXSIEM_RELEASES_TOKEN: the job succeeds, publishes nothing and says why — a release is not failed for a token not created yet");
    ok(/enabled=true/.test(tokenStep("t").out), "…and with the token it publishes");
    const gated = steps.filter((s) => s.run && !String(s.name).startsWith("Is the public repository's token configured"));
    ok(gated.length >= 5 && gated.every((s) => s.if === "steps.token.outputs.enabled == 'true'"),
      `every later step runs only when the token is there (${gated.length} step(s))`);
    writeFileSync(base.GITHUB_OUTPUT, "");

    const repoStep = runStep(stepRun("Read the public release repository"), ws, base);
    const slugOut = /slug=(.+)/.exec(readFileSync(base.GITHUB_OUTPUT, "utf8"))?.[1];
    ok(repoStep.status === 0 && slugOut === BRAND_RELEASE_REPO_SLUG, `the workflow reads ${BRAND_RELEASE_REPO_SLUG} from shared/brand.ts (${slugOut})`);
    const same = runStep(stepRun("Read the public release repository"), ws, { ...base, GITHUB_REPOSITORY: BRAND_RELEASE_REPO_SLUG.toUpperCase() });
    ok(same.status !== 0, "…and refuses to treat THIS repository as the public one");

    const collect = runStep(stepRun("Collect the release files"), ws, { ...base, PUBLIC_REPO: BRAND_RELEASE_REPO_SLUG });
    const copied = existsSync(join(ws, "out")) ? readdirSync(join(ws, "out")).sort() : [];
    ok(collect.status === 0, `the collect step runs (exit ${collect.status} ${collect.stderr.trim().slice(0, 200)})`);
    ok(copied.join(",") === "ExSIEMAgent-1.29.7.msi,ExSIEMAgent-1.29.7.msi.sha256,SHA256SUMS,SHA256SUMS.pem,SHA256SUMS.sig,addons-manifest.json,addons-manifest.json.pem,addons-manifest.json.sig,exsiem-ktel-ebpf-linux-amd64",
      `only allow-listed release files are copied — no source archive, notes or anything else (${copied.join(", ")})`);
    rmSync(join(ws, "out"), { recursive: true, force: true });
    const badSidecar = runStep(stepRun("Collect the release files"), ws, { ...base, SIDECAR: "0".repeat(64) });
    ok(badSidecar.status !== 0 && /does not match its \.sha256 sidecar/.test(badSidecar.stdout + badSidecar.stderr),
      "an MSI that does not match its sidecar is refused before anything is published");
    rmSync(join(ws, "out"), { recursive: true, force: true });
    runStep(stepRun("Collect the release files"), ws, base);

    const notesStep = runStep(stepRun("Write latest.json"), ws, { ...base, PUBLIC_REPO: BRAND_RELEASE_REPO_SLUG });
    const manifest = existsSync(join(ws, "latest.json")) ? JSON.parse(readFileSync(join(ws, "latest.json"), "utf8")) : {};
    ok(notesStep.status === 0 && rd.parseLatestManifest(JSON.stringify(manifest))?.version === "9.9.9",
      "latest.json is a manifest the server's own parser accepts");
    ok(manifest.releasedOn === "2026-10-21" && manifest.files?.some((f: any) => f.name === "ExSIEMAgent-1.29.7.msi" && f.sha256 === msiSha),
      "…carrying the CHANGELOG date and each file's sha256");
    const publicNotes = existsSync(join(ws, "PUBLIC_NOTES.md")) ? readFileSync(join(ws, "PUBLIC_NOTES.md"), "utf8") : "";
    ok(!/secret details/.test(publicNotes + JSON.stringify(manifest)),
      "the CHANGELOG's text is NOT published — a fix can be described in detail before customers have it");

    const publish = (extra: Record<string, string>) => {
      if (existsSync(ghLog)) rmSync(ghLog);
      const r = runStep(stepRun("Publish to the public repository"), ws, { ...base, PUBLIC_REPO: BRAND_RELEASE_REPO_SLUG, GH_TOKEN: "public-token", ...extra });
      return { r, calls: existsSync(ghLog) ? readFileSync(ghLog, "utf8").trim().split("\n") : [] };
    };
    const first = publish({ PUBLIC_TAGS: "v1.0.0 v9.9.9" });
    const writes = first.calls.filter((l) => / gh release (create|upload|edit)/.test(l));
    ok(first.r.status === 0 && writes.length >= 3, `the publish step runs: create, upload, mark latest (${writes.length} write(s))`);
    ok(writes.every((l) => l.includes(`--repo ${BRAND_RELEASE_REPO_SLUG}`) && l.startsWith("GH_TOKEN=public-token ")),
      "EVERY write targets the public repository with its own token — nothing is written to the private one");
    ok(writes.some((l) => / gh release upload v9\.9\.9 .*latest\.json/.test(l)) && writes.some((l) => /--latest$/.test(l)),
      "latest.json is uploaded and the newest version is marked latest");
    const older = publish({ PUBLIC_TAGS: "v9.9.9 v10.0.0", PUBLIC_HAS_RELEASE: "0" });
    ok(!older.calls.some((l) => / --latest$/.test(l)) && !older.calls.some((l) => / gh release create /.test(l)),
      "re-publishing an OLDER version replaces its files without stealing 'latest' (every server reads latest.json from it)");
  }

  // ───────────────────────── 7. nothing new downloads from the source repository
  console.log("\n7. no code downloads from the source repository's releases or API (a new attempt fails here)");
  {
    const walk = (dir: string, out: string[] = []): string[] => {
      for (const n of readdirSync(dir)) {
        if (n === "node_modules" || n.startsWith(".")) continue;
        const p = join(dir, n);
        if (statSync(p).isDirectory()) walk(p, out); else out.push(p);
      }
      return out;
    };
    const offenders: string[] = [];
    for (const f of walk(join(ROOT, "server")).filter((p) => p.endsWith(".ts"))) {
      if (/\bBRAND_REPO_API\b/.test(readFileSync(f, "utf8"))) offenders.push(relative(ROOT, f));
    }
    const privateSlug = new RegExp(BRAND_REPO_SLUG.replace("/", "\\/"), "i");
    for (const f of [...walk(join(ROOT, "tools")), ...walk(join(ROOT, "scripts"))].filter((p) => p.endsWith(".sh"))) {
      const src = readFileSync(f, "utf8");
      const downloadsRelease = /releases\/download|api\.github\.com\/repos/.test(src);
      if (downloadsRelease && (privateSlug.test(src) || /BRAND_REPO_(OWNER|NAME) =/.test(src))) offenders.push(relative(ROOT, f));
    }
    ok(offenders.length === 0, `no server code uses the source repository's API, and no script downloads its releases (${offenders.join(", ") || "none"})`);
  }

  // ───────────────────────── 8. the documents
  console.log("\n8. the documents describe a public source repository, and say where downloads come from");
  {
    const readme = read("README.md");
    const quick = readme.slice(readme.indexOf("## Quick Start"), readme.indexOf("## Quick Start") + 3000);
    const blocks = [...quick.matchAll(/```bash\n([\s\S]*?)```/g)].map((m) => m[1]);
    ok(/git clone https:\/\/github\.com\/ExSIEM\/ExSIEM-fixed\.git/.test(blocks[0] ?? "") && /sudo bash install\.sh/.test(blocks[0] ?? "") && !/raw\.githubusercontent/.test(blocks[0] ?? ""),
      "README's Quick Start leads with a clone — the path you can read before running it as root");
    const oneLiner = /^curl -fsSL https:\/\/raw\.githubusercontent\.com\/ExSIEM\/ExSIEM-fixed\/main\/install\.sh \| sudo bash -s -- /m;
    const between = quick.slice(quick.indexOf(blocks[0] ?? "\0"), quick.indexOf(blocks[1] ?? "\0"));
    ok(oneLiner.test(blocks[1] ?? "") && !/beta|private|404|until then/i.test(between),
      "…and the one-liner is the very next block, offered as an equal alternative with no beta caveat");

    // The phrases of the private beta, in every current install/update document
    // and in what the server tells an operator. CHANGELOG.md and
    // docs/RELEASE_HISTORY.md are history and are not read.
    const BETA = /private beta|beta access|beta repository|after the private|during the beta|while the source is private|source (repository )?is private|repository is private|answers 404 for it/i;
    const current = ["README.md", "GETTING_STARTED.md", "DEPLOYMENT.md", "docs/DEPLOYMENT.md", "docs/UBUNTU_DEPLOYMENT.md",
      "docs/CONFIGURATION.md", "docs/UBUNTU_24_COMPATIBILITY.md", "CLAUDE.md", "server/lib/releaseDownloads.ts", "server/updateService.ts", "client/src/pages/update-center.tsx"];
    for (const doc of current) {
      const hits = read(doc).split("\n").map((l, i) => ({ l, i })).filter(({ l }) => BETA.test(l));
      ok(hits.length === 0, `${doc}: no private-beta wording left (${hits.map((h) => `${h.i + 1}: ${h.l.trim().slice(0, 80)}`).join(" | ") || "none"})`);
    }
    for (const doc of ["README.md", "GETTING_STARTED.md", "DEPLOYMENT.md", "docs/DEPLOYMENT.md"]) {
      ok(/sudo exsiem-update\s*$/m.test(read(doc)) && /exsiem-update --source/.test(read(doc)),
        `${doc}: a plain \`sudo exsiem-update\` is the update, with --source for a host that cannot reach GitHub`);
    }
    const conf = read("docs/CONFIGURATION.md");
    ok(/## The public release repository/.test(conf) && conf.includes(BRAND_RELEASE_REPO_SLUG) && /EXSIEM_RELEASES_TOKEN/.test(conf),
      "docs/CONFIGURATION.md says what the public repository holds and how to give CI its token");
    ok(/\| `EXSIEM_RELEASE_DOWNLOADS` \|/.test(conf) && /^# EXSIEM_RELEASE_DOWNLOADS=/m.test(read(".env.example")), "EXSIEM_RELEASE_DOWNLOADS is documented and offered");
    const claude = read("CLAUDE.md");
    ok(/## Downloads come from the release repository/.test(claude) && claude.includes(BRAND_RELEASE_REPO_SLUG) && /BRAND_RELEASE_REPO/.test(claude) &&
       /releaseFileUrl\(\)/.test(claude) && /releaseDownloadsEnabled\(\)/.test(claude) && /allow-list/.test(claude),
      "CLAUDE.md names the release repository, releaseFileUrl()/releaseDownloadsEnabled() and the allow-list, so the next session publishes there");
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} downloads-come-from-the-release-repository: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`   - ${f}`); process.exit(1); }
process.exit(0);
