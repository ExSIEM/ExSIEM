/** ExSIEM — release regression test. */
/**
 * The Git half of the configuration backup, against a real `git` and real
 * repositories on local disk.
 *
 * server/lib/gitPush.ts commits a directory of files to somebody else's
 * repository with a stored credential. The properties that make that safe are
 * checked here by doing it:
 *
 *   - the managed directory is replaced (added, changed AND deleted objects),
 *     and nothing outside it is touched;
 *   - unchanged content makes no commit;
 *   - the remote's tree never reaches this disk — a symlink planted in the
 *     repository where the backup directory goes cannot redirect a write;
 *   - history is never rewritten;
 *   - the token is in neither argv nor the URL nor an error message;
 *   - only https:// remotes pass, and no branch or folder can read as an option.
 *
 * Needs git (CI images and the installer both carry it). No database.
 * Run: npx tsx tests/config-git-backup-push.test.ts
 */
import fs from "fs";
import os from "os";
import path from "path";
import { execFileSync } from "child_process";
import { pushSnapshot, probeRemote, remoteUrlProblem, branchProblem, pathPrefixProblem, gitVersion, GitPushError } from "../server/lib/gitPush";

let passed = 0;
const failures: string[] = [];
function check(name: string, ok: boolean, detail = "") {
  if (ok) { passed++; console.log(`  ✓ ${name}`); }
  else { failures.push(name); console.log(`  ✗ ${name}${detail ? `\n      ${detail}` : ""}`); }
}

const version = await gitVersion();
if (!version) {
  // Not a pass: the thing under test did not run.
  console.log("\n  ✗ FAIL: git is not installed, so the Git configuration backup could not be exercised.\n");
  process.exit(1);
}

const sand = fs.mkdtempSync(path.join(os.tmpdir(), "cfggit-test-"));
const realGit = execFileSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).trim();
const g = (cwd: string, ...args: string[]) => execFileSync(realGit, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
  env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1", GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t" } }).trim();
const TOKEN = "ghp_SuperSecretTokenValue0123456789";
const savedPath = process.env.PATH;

try {
  // A shim named `git` first on PATH that records every argv it is given, then
  // runs the real one. What the module passes on the command line is read from
  // this log, not inferred from the source.
  const shimDir = path.join(sand, "shim");
  fs.mkdirSync(shimDir);
  const argvLog = path.join(sand, "argv.log");
  fs.writeFileSync(path.join(shimDir, "git"), `#!/bin/sh\nprintf '%s\\n' "$*" >> "${argvLog}"\nexec "${realGit}" "$@"\n`, { mode: 0o755 });
  process.env.PATH = `${shimDir}${path.delimiter}${savedPath}`;

  const remote = path.join(sand, "remote.git");
  g(sand, "init", "-q", "--bare", "-b", "main", remote);
  // The repository already has content of its own, outside the backup folder.
  const seed = path.join(sand, "seed");
  g(sand, "clone", "-q", remote, seed);
  fs.writeFileSync(path.join(seed, "OWNERS.md"), "the SOC team\n");
  fs.mkdirSync(path.join(seed, "runbooks"));
  fs.writeFileSync(path.join(seed, "runbooks", "phishing.md"), "step 1\n");
  g(seed, "add", "-A"); g(seed, "commit", "-q", "-m", "seed"); g(seed, "push", "-q", "origin", "HEAD:main");
  const seedTip = g(remote, "rev-parse", "main");

  const base = { remoteUrl: remote, branch: "main", pathPrefix: "exsiem-config/acme", authorName: "ExSIEM", authorEmail: "config-backup@exsiem.invalid",
    message: "ExSIEM configuration: Acme", allowLocalRemote: true, auth: { username: "exsiem", token: TOKEN } };
  const tree = () => g(remote, "ls-tree", "-r", "--name-only", "main").split("\n").sort();
  const show = (p: string) => g(remote, "show", `main:${p}`);

  console.log("\n── a backup is one commit that replaces its own folder ──");
  check("the probe finds the existing branch without writing", (await probeRemote(base)).exists === true && g(remote, "rev-parse", "main") === seedTip);
  check("…and reports a branch that does not exist yet", (await probeRemote({ ...base, branch: "config" })).exists === false);

  const first = await pushSnapshot({ ...base, files: new Map([["detection/a.json", "{\"v\":1}\n"], ["detection/b.json", "{\"v\":1}\n"], ["manifest.json", "{}\n"]]) });
  check("the first backup is pushed", first.status === "pushed" && first.filesChanged === 3 && /^[0-9a-f]{40}$/.test(first.commit ?? ""), JSON.stringify(first));
  check("its files are under the folder", tree().includes("exsiem-config/acme/detection/a.json") && show("exsiem-config/acme/detection/a.json") === "{\"v\":1}");
  check("what the repository already held is untouched", tree().includes("OWNERS.md") && show("OWNERS.md") === "the SOC team" && show("runbooks/phishing.md") === "step 1");
  check("history was added to, not replaced", g(remote, "rev-parse", "main~1") === seedTip && g(remote, "rev-parse", "main") === first.commit);
  check("the commit is authored as ExSIEM", g(remote, "log", "-1", "--format=%an <%ae>|%s", "main") === "ExSIEM <config-backup@exsiem.invalid>|ExSIEM configuration: Acme");

  const again = await pushSnapshot({ ...base, files: new Map([["detection/a.json", "{\"v\":1}\n"], ["detection/b.json", "{\"v\":1}\n"], ["manifest.json", "{}\n"]]) });
  check("the same content again makes no commit", again.status === "unchanged" && again.filesChanged === 0 && g(remote, "rev-parse", "main") === first.commit, JSON.stringify(again));

  const third = await pushSnapshot({ ...base, files: new Map([["detection/a.json", "{\"v\":2}\n"], ["detection/c.json", "{\"v\":1}\n"], ["manifest.json", "{}\n"]]) });
  check("a changed, an added and a deleted object are one commit of exactly those three",
    third.status === "pushed" && third.changes.sort().join("|") === "A exsiem-config/acme/detection/c.json|D exsiem-config/acme/detection/b.json|M exsiem-config/acme/detection/a.json", third.changes.join("|"));
  check("the deleted object is gone from the repository", !tree().includes("exsiem-config/acme/detection/b.json"));
  check("…and the rest of the repository is still there", tree().includes("OWNERS.md") && tree().includes("runbooks/phishing.md"));

  const other = await pushSnapshot({ ...base, pathPrefix: "exsiem-config/globex", files: new Map([["manifest.json", "{\"t\":\"globex\"}\n"]]) });
  check("a second tenant in the same repository gets its own folder and disturbs nobody's",
    other.status === "pushed" && tree().includes("exsiem-config/globex/manifest.json") && tree().includes("exsiem-config/acme/detection/a.json"));

  const fresh = await pushSnapshot({ ...base, branch: "config-backup", files: new Map([["manifest.json", "{}\n"]]) });
  check("a branch that does not exist is created with only the backup in it",
    fresh.status === "pushed" && g(remote, "ls-tree", "-r", "--name-only", "config-backup") === "exsiem-config/acme/manifest.json");

  console.log("\n── the remote's content never reaches this disk ──");
  {
    // Someone with write access to the repository replaces the backup folder
    // with a symlink to a directory on the server. A checkout would create the
    // link and the next write would go through it.
    const victim = path.join(sand, "victim");
    fs.mkdirSync(victim);
    const evil = path.join(sand, "evil.git");
    g(sand, "init", "-q", "--bare", "-b", "main", evil);
    const w = path.join(sand, "evil-work");
    g(sand, "clone", "-q", evil, w);
    fs.symlinkSync(victim, path.join(w, "exsiem-config"));
    g(w, "add", "-A"); g(w, "commit", "-q", "-m", "plant"); g(w, "push", "-q", "origin", "HEAD:main");
    check("the planted link is really in the repository", g(evil, "ls-tree", "main").startsWith("120000"));
    const r = await pushSnapshot({ ...base, remoteUrl: evil, pathPrefix: "exsiem-config", files: new Map([["manifest.json", "{}\n"], ["detection/a.json", "{}\n"]]) });
    check("the backup still succeeds", r.status === "pushed", JSON.stringify(r));
    check("nothing was written through the link", fs.readdirSync(victim).length === 0, fs.readdirSync(victim).join(", "));
    check("the link is replaced by a real folder holding the backup",
      g(evil, "ls-tree", "main").startsWith("040000") && g(evil, "ls-tree", "-r", "--name-only", "main").includes("exsiem-config/manifest.json"));
  }
  {
    let refused = "";
    try { await pushSnapshot({ ...base, files: new Map([["../../outside.json", "{}\n"]]) }); } catch (e: any) { refused = e.message; }
    check("a file path that climbs out of the folder is refused, not written", /unsafe path/.test(refused) && !fs.existsSync(path.join(sand, "outside.json")), refused);
  }

  console.log("\n── the credential stays where it was put ──");
  {
    const argv = fs.readFileSync(argvLog, "utf8");
    const b64 = Buffer.from(`exsiem:${TOKEN}`).toString("base64");
    check(`git was really driven through the shim (${argv.split("\n").length - 1} invocations)`, argv.split("\n").length > 30);
    check("the token is on no command line, raw or encoded", !argv.includes(TOKEN) && !argv.includes(b64));
    check("the token is not stored in the remote repository's config or objects",
      !fs.readFileSync(path.join(remote, "config"), "utf8").includes(TOKEN) && !g(remote, "log", "-p", "--all").includes(TOKEN));
    let err = "";
    try { await pushSnapshot({ ...base, remoteUrl: path.join(sand, "does-not-exist.git"), files: new Map([["a.json", "{}\n"]]) }); } catch (e: any) { err = String(e?.message); }
    check("a failed push is a GitPushError that names the step", /^git ls-remote failed:/.test(err), err);
    check("…and its message carries neither the token nor its encoding", !err.includes(TOKEN) && !err.includes(b64));
    check("no scratch directory is left behind, on success or failure",
      fs.readdirSync(os.tmpdir()).filter((d) => d.startsWith("exsiem-cfggit-")).length === 0);
  }

  console.log("\n── only what is safe to hand to git is accepted ──");
  {
    const badUrls = ["http://git.example.com/soc/config.git", "ssh://git@git.example.com/soc/config.git", "git@github.com:soc/config.git",
      "file:///etc", "/etc", "ext::sh -c 'id'", "https://user:tok@git.example.com/soc/config.git", "https://git.example.com/soc/config.git?x=1",
      "https://git.example.com/soc/config.git#frag", "-oProxyCommand=id", "", "https://git.example.com/a b.git"];
    for (const u of badUrls) check(`remote refused: ${JSON.stringify(u).slice(0, 60)}`, remoteUrlProblem(u) !== null);
    check("an https remote is accepted", remoteUrlProblem("https://git.example.com/soc/config.git") === null && remoteUrlProblem("https://gitlab.internal:8443/group/sub/repo") === null);
    let local = "";
    try { await pushSnapshot({ ...base, allowLocalRemote: false, files: new Map([["a.json", "{}\n"]]) }); } catch (e: any) { local = e instanceof GitPushError ? e.step : "threw something else"; }
    check("a local path is refused unless the caller is a test", local === "validate", local);

    for (const b of ["-x", "--upload-pack=id", "a..b", "a b", "main:refs/heads/prod", "+main", "x.lock", ".hidden", "a//b", "trailing/", "", "refs/heads/~x"]) {
      check(`branch refused: ${JSON.stringify(b)}`, branchProblem(b) !== null);
    }
    check("ordinary branch names are accepted", ["main", "config-backup", "soc/exsiem", "release_1.2"].every((b) => branchProblem(b) === null));
    for (const p of ["../x", "/abs", ".git", "a/.git/hooks", "a/../b", "-x", "a b", "", "a//b", "a/"]) {
      check(`folder refused: ${JSON.stringify(p)}`, pathPrefixProblem(p) !== null);
    }
    check("ordinary folders are accepted", ["exsiem-config", "exsiem-config/acme", "soc/siem/tenant_1"].every((p) => pathPrefixProblem(p) === null));
  }
} finally {
  process.env.PATH = savedPath;
  fs.rmSync(sand, { recursive: true, force: true });
}

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) { console.log(`✓ config git backup push: ${passed} assertions passed`); process.exit(0); }
console.log(`✗ ${failures.length} failed: ${failures.join("; ")}`);
process.exit(1);
