/**
 * Commit a set of files under one directory of a remote Git repository, and
 * push — the transport half of the Git configuration backup.
 *
 * It runs the system `git` in a throwaway directory and never checks the
 * remote's content out. That is deliberate. The remote repository belongs to
 * someone else and its tree is untrusted input: a checkout would materialise
 * whatever is in it — including a symlink named like the backup directory,
 * through which the next write would land outside the scratch directory as the
 * service account. So the remote commit is read into the INDEX only
 * (`read-tree`), the managed directory is dropped from the index, the new files
 * are written into an otherwise empty work tree and added, and the commit is
 * made from the index. Paths outside the managed directory pass through
 * untouched without ever existing on this disk.
 *
 * What the child process is allowed to do is fixed here, not inherited:
 *   - no system or user git configuration, no hooks, no credential helper, no
 *     prompt (it would hang a server), no signing program;
 *   - HTTPS only (`protocol.allow=never` + `protocol.https.allow=always`), and
 *     no redirect is followed — the Authorization header goes to the host the
 *     administrator named and nowhere else;
 *   - the token travels in the environment as `http.extraHeader`, never in the
 *     URL (which git stores in its config and prints in errors) and never in
 *     argv (which every local user can read from /proc);
 *   - never a force push. A remote that moved is fetched again and the commit
 *     rebuilt on top, once.
 *
 * A local path is accepted as a remote only when the caller passes
 * `allowLocalRemote`, which nothing but the tests does.
 */
import { execFile } from "child_process";
import fs from "fs/promises";
import os from "os";
import path from "path";

export interface GitPushOptions {
  remoteUrl: string;
  branch: string;
  /** Directory inside the repository this backup owns. Everything in it is replaced. */
  pathPrefix: string;
  /** Path relative to `pathPrefix` (forward slashes) → file text. */
  files: Map<string, string>;
  auth?: { username: string; token: string } | null;
  authorName: string;
  authorEmail: string;
  message: string;
  /** Tests only: accept an absolute local path as the remote. */
  allowLocalRemote?: boolean;
  timeoutMs?: number;
}

export interface GitPushResult {
  status: "pushed" | "unchanged";
  /** The commit now at the branch tip that holds this snapshot (null: unchanged on an empty remote). */
  commit: string | null;
  filesChanged: number;
  /** `A path` / `M path` / `D path`, capped. */
  changes: string[];
}

export class GitPushError extends Error {
  constructor(message: string, readonly step: string) { super(message); this.name = "GitPushError"; }
}

const BRANCH = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$/;

/** Why a branch name is not acceptable, or null. Stricter than git: nothing that could read as an option or a refspec. */
export function branchProblem(branch: unknown): string | null {
  if (typeof branch !== "string" || !BRANCH.test(branch)) return "Branch must be 1–200 characters of letters, digits, '.', '_', '-' and '/', starting with a letter or digit";
  if (branch.includes("..") || branch.includes("//") || /[./]$/.test(branch) || /\.lock(\/|$)/.test(branch) || branch.split("/").some((s) => s.startsWith("."))) {
    return "Branch is not a valid Git branch name";
  }
  return null;
}

/** Why a directory inside the repository is not acceptable, or null. */
export function pathPrefixProblem(prefix: unknown): string | null {
  if (typeof prefix !== "string" || prefix.length === 0 || prefix.length > 200) return "Folder must be 1–200 characters";
  const segs = prefix.split("/");
  for (const s of segs) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(s)) return "Folder must be a relative path of names made of letters, digits, '.', '_' and '-'";
    if (s.toLowerCase() === ".git" || s.includes("..")) return "Folder is not allowed";
  }
  return null;
}

/**
 * Why a remote URL is not acceptable on its face, or null. Reachability and the
 * private-address policy are the caller's (server/configGitBackup.ts), because
 * they need DNS and the deployment's outbound policy.
 */
export function remoteUrlProblem(raw: unknown): string | null {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 2048) return "Repository URL is required (at most 2,048 characters)";
  let u: URL;
  try { u = new URL(raw); } catch { return "Repository URL is not a valid URL"; }
  if (u.protocol !== "https:") return "Repository URL must start with https:// — the access token is sent to it";
  if (u.username || u.password) return "Do not put a username or token in the repository URL — enter them in their own fields, where they are stored encrypted";
  if (u.search || u.hash) return "Repository URL must not carry a query string or fragment";
  if (/[\s\\]/.test(raw) || raw.includes("::")) return "Repository URL contains characters Git would interpret";
  return null;
}

function run(cwd: string, env: NodeJS.ProcessEnv, args: string[], step: string, timeoutMs: number, okCodes: number[] = [0]): Promise<{ code: number; stdout: string }> {
  return new Promise((resolve, reject) => {
    execFile("git", args, { cwd, env, timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, windowsHide: true }, (err, stdout, stderr) => {
      const code = err ? (typeof (err as any).code === "number" ? (err as any).code : -1) : 0;
      if (okCodes.includes(code)) return resolve({ code, stdout: String(stdout) });
      if ((err as any)?.code === "ENOENT") return reject(new GitPushError("git is not installed on this server", step));
      if ((err as any)?.killed) return reject(new GitPushError(`git ${step} timed out after ${Math.round(timeoutMs / 1000)} s`, step));
      reject(new GitPushError(`git ${step} failed: ${scrub(String(stderr || (err as any)?.message || "unknown error"), env)}`, step));
    });
  });
}

// git's own messages do not contain the header, but a message is about to be
// stored and shown to an administrator: take the value out regardless.
function scrub(text: string, env: NodeJS.ProcessEnv): string {
  let out = text;
  for (let i = 0; env[`GIT_CONFIG_VALUE_${i}`] !== undefined; i++) {
    const v = env[`GIT_CONFIG_VALUE_${i}`]!;
    if (/^authorization:/i.test(v)) {
      out = out.split(v).join("[authorization]");
      const b64 = v.split(" ").pop();
      if (b64 && b64.length > 8) out = out.split(b64).join("[credential]");
    }
  }
  return out.replace(/\s+/g, " ").trim().slice(0, 600);
}

function gitEnv(home: string, o: Pick<GitPushOptions, "auth" | "authorName" | "authorEmail" | "allowLocalRemote">, local: boolean): NodeJS.ProcessEnv {
  const cfg: [string, string][] = [
    ["core.hooksPath", "/dev/null"],
    ["core.symlinks", "false"],
    ["core.autocrlf", "false"],
    ["core.fsmonitor", "false"],
    ["core.askPass", ""],
    ["credential.helper", ""],
    ["commit.gpgsign", "false"],
    ["gc.auto", "0"],
    ["init.defaultBranch", "exsiem-scratch"],
    ["user.name", o.authorName],
    ["user.email", o.authorEmail],
    ["protocol.allow", "never"],
    ["protocol.https.allow", "always"],
    ["http.followRedirects", "false"],
    ["http.lowSpeedLimit", "1000"],
    ["http.lowSpeedTime", "60"],
  ];
  if (local && o.allowLocalRemote) cfg.push(["protocol.file.allow", "always"]);
  if (o.auth?.token) {
    const basic = Buffer.from(`${o.auth.username || "exsiem"}:${o.auth.token}`, "utf8").toString("base64");
    cfg.push(["http.extraHeader", `Authorization: Basic ${basic}`]);
  }
  const env: NodeJS.ProcessEnv = {
    PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    HOME: home,
    LC_ALL: "C",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_TERMINAL_PROMPT: "0",
    GIT_CONFIG_COUNT: String(cfg.length),
  };
  cfg.forEach(([k, v], i) => { env[`GIT_CONFIG_KEY_${i}`] = k; env[`GIT_CONFIG_VALUE_${i}`] = v; });
  // The deployment's egress proxy applies to git like to every other outbound call.
  // PATH is the operating system's, passed through so `git` is found where this
  // host keeps it; nothing else of the server's environment reaches the child.
  for (const k of ["PATH", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "GIT_SSL_CAINFO"]) {
    if (process.env[k]) env[k] = process.env[k];
  }
  return env;
}

/** The installed git's version string, or null when there is none. */
export function gitVersion(): Promise<string | null> {
  return new Promise((resolve) => {
    execFile("git", ["--version"], { timeout: 5000 }, (err, stdout) => resolve(err ? null : String(stdout).trim().replace(/^git version /, "")));
  });
}

function checkRemote(o: Pick<GitPushOptions, "remoteUrl" | "allowLocalRemote">): boolean {
  const local = !!o.allowLocalRemote && path.isAbsolute(o.remoteUrl);
  if (!local) {
    const p = remoteUrlProblem(o.remoteUrl);
    if (p) throw new GitPushError(p, "validate");
  }
  return local;
}

/**
 * Ask the remote for one branch. Proves the URL, the credential and the network
 * path without writing anything. `exists` is false for a repository that has no
 * such branch yet — a first backup creates it.
 */
export async function probeRemote(o: Pick<GitPushOptions, "remoteUrl" | "branch" | "auth" | "allowLocalRemote" | "timeoutMs">): Promise<{ exists: boolean }> {
  const bp = branchProblem(o.branch);
  if (bp) throw new GitPushError(bp, "validate");
  const local = checkRemote(o);
  const home = await fs.mkdtemp(path.join(os.tmpdir(), "exsiem-cfggit-"));
  try {
    const env = gitEnv(home, { auth: o.auth, authorName: "ExSIEM", authorEmail: "exsiem@localhost", allowLocalRemote: o.allowLocalRemote }, local);
    const r = await run(home, env, ["ls-remote", "--heads", "--", o.remoteUrl, `refs/heads/${o.branch}`], "ls-remote", o.timeoutMs ?? 60_000);
    return { exists: r.stdout.trim().length > 0 };
  } finally {
    await fs.rm(home, { recursive: true, force: true });
  }
}

async function attempt(o: GitPushOptions, local: boolean): Promise<GitPushResult> {
  const timeout = o.timeoutMs ?? 120_000;
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "exsiem-cfggit-"));
  const work = path.join(root, "w");
  try {
    await fs.mkdir(work, { mode: 0o700 });
    const env = gitEnv(root, o, local);
    const git = (args: string[], step: string, ok?: number[]) => run(work, env, args, step, timeout, ok);
    const ref = `refs/heads/${o.branch}`;

    await git(["init", "-q"], "init");
    await git(["remote", "add", "--", "origin", o.remoteUrl], "remote add");
    const heads = await git(["ls-remote", "--heads", "origin", ref], "ls-remote");
    const hasBranch = heads.stdout.trim().length > 0;
    await git(["symbolic-ref", "HEAD", ref], "symbolic-ref");
    if (hasBranch) {
      await git(["fetch", "-q", "--depth", "1", "--no-tags", "origin", `+${ref}:refs/remotes/origin/base`], "fetch");
      await git(["update-ref", ref, "refs/remotes/origin/base"], "update-ref");
      // Index only — the remote's tree never reaches the work tree.
      await git(["read-tree", "HEAD"], "read-tree");
      await git(["rm", "-r", "-q", "--cached", "--ignore-unmatch", "--", o.pathPrefix], "rm --cached");
    }

    for (const [rel, text] of o.files) {
      // The snapshot builder only emits safe relative paths; this refuses anything else rather than trusting that.
      if (rel.startsWith("/") || rel.split("/").some((s) => s === "" || s === "." || s === ".." || s.toLowerCase() === ".git")) {
        throw new GitPushError(`refusing to write an unsafe path: ${rel.slice(0, 120)}`, "write");
      }
      const abs = path.join(work, o.pathPrefix, rel);
      await fs.mkdir(path.dirname(abs), { recursive: true });
      await fs.writeFile(abs, text, { mode: 0o600 });
    }
    if (o.files.size > 0) await git(["add", "--", o.pathPrefix], "add");

    const against = hasBranch ? "HEAD" : "4b825dc642cb6eb9a060e54bf8d69288fbee4904"; // git's empty tree
    const diff = await git(["diff", "--cached", "--name-status", "--no-renames", against, "--", o.pathPrefix], "diff");
    const changes = diff.stdout.split("\n").filter(Boolean).map((l) => l.replace(/\t/, " "));
    if (changes.length === 0) {
      const head = hasBranch ? (await git(["rev-parse", "HEAD"], "rev-parse")).stdout.trim() : null;
      return { status: "unchanged", commit: head, filesChanged: 0, changes: [] };
    }
    await git(["commit", "-q", "--no-verify", "-m", o.message], "commit");
    await git(["push", "-q", "origin", `HEAD:${ref}`], "push");
    const commit = (await git(["rev-parse", "HEAD"], "rev-parse")).stdout.trim();
    return { status: "pushed", commit, filesChanged: changes.length, changes: changes.slice(0, 200) };
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
}

/**
 * Replace `pathPrefix` on `branch` of the remote with `files`, as one commit.
 * No commit is made when nothing differs.
 */
export async function pushSnapshot(o: GitPushOptions): Promise<GitPushResult> {
  const bp = branchProblem(o.branch);
  if (bp) throw new GitPushError(bp, "validate");
  const pp = pathPrefixProblem(o.pathPrefix);
  if (pp) throw new GitPushError(pp, "validate");
  const local = checkRemote(o);
  try {
    return await attempt(o, local);
  } catch (e) {
    // Someone else pushed between our fetch and our push. Rebuild on the new
    // tip once; a second rejection is reported, never forced.
    if (e instanceof GitPushError && e.step === "push" && /rejected|non-fast-forward|fetch first/i.test(e.message)) {
      return attempt(o, local);
    }
    throw e;
  }
}
