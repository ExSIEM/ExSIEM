/**
 * Pull a recommended model, from the UI, with progress.
 *
 * A recommendation an operator cannot act on is a suggestion to go and read some
 * documentation. This closes the loop: the console names the best model for the
 * box and offers to fetch it.
 *
 * THREE THINGS THIS MUST NOT BECOME, because it takes a model name from a browser
 * and hands it to a daemon that downloads and executes weights:
 *
 *  1. An arbitrary-registry fetcher. The tag is checked against MODEL_CATALOG by
 *     exact match — an ALLOWLIST, not a pattern. A name that is not in the catalog
 *     is refused before anything is contacted, so `../`, a private registry host,
 *     a `:latest` on an unvetted repo, or a shell metacharacter never reach Ollama.
 *
 *  2. An SSRF primitive. The Ollama endpoint comes from local discovery, never from
 *     the request. There is no field a caller can set to redirect the pull.
 *
 *  3. A cross-tenant channel. Jobs are recorded with the tenant that started them
 *     and are only readable by that tenant, because a job id would otherwise let
 *     one tenant watch another's installs — and the registered model row is written
 *     to the caller's tenant, mirroring the tenant scoping ollamaDiscovery already
 *     enforces on discovery.
 *
 * Progress is read from Ollama's NDJSON pull stream. A pull that is interrupted
 * by a restart is not resumed, and the UI shows it as failed rather than
 * pretending it is still running.
 *
 * WHAT "DONE" MEANS (security review 2026-11-21, A5–A8). A job is `done` only
 * when all of this is true, and each part used to be assumed:
 *
 *  - the daemon said the pull succeeded, or — when the stream ended without
 *    saying so — the daemon was asked and lists exactly this model (A5: one
 *    finished layer followed by end-of-stream was reported as installed);
 *  - the model was registered for the tenant and its row was read back (A7:
 *    registration ran inside the polling GET, its flag was set before it had
 *    succeeded, a failure was logged and never retried, and the console said
 *    "registered and ready" regardless).
 *
 * A pull that downloaded but was not registered ends as `downloaded`, with the
 * reason, and can be registered again without downloading again.
 *
 * One pull per tenant, across every worker process on the host (A6: the check
 * and the reservation were separated by an await, so two requests both passed
 * it; and each worker kept its own table). The slot is a lock file, created
 * exclusively before anything is awaited. A pull whose stream goes silent is
 * aborted after an idle deadline and gives the slot back (A8: it used to hold
 * it for as long as the connection stayed open).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { catalogModel } from "./aiModelCatalog";
import { discoverOllama } from "./ollamaDiscovery";
import { createChildLogger } from "./logger";

const log = createChildLogger("ai-model-installer");

/**
 * `done`       — downloaded, confirmed, and registered for the tenant.
 * `downloaded` — on the daemon, but NOT registered (see `registration`). Terminal.
 * `failed`     — not installed.
 */
export type InstallStatus = "queued" | "downloading" | "verifying" | "registering" | "done" | "downloaded" | "failed";
export type RegistrationState = "pending" | "done" | "failed" | "skipped";

export interface InstallJob {
  id: string;
  tag: string;
  tenantId: string | null;
  status: InstallStatus;
  /** 0-100, or null while Ollama has not reported a total yet. */
  percent: number | null;
  downloadedBytes: number;
  totalBytes: number;
  /** Ollama's own phase string ("pulling manifest", "verifying sha256 digest", …). */
  phase: string;
  error?: string;
  /** Whether the model row for the tenant exists. `done` requires "done". */
  registration: RegistrationState;
  /** Why registration did not happen, when it did not. */
  registrationError?: string;
  startedAt: number;
  finishedAt?: number;
}

/** Seconds a pull may go without a single byte from the daemon before it is aborted. */
export function pullIdleTimeoutMs(env: NodeJS.ProcessEnv = process.env): number {
  const n = Number(env.AI_MODEL_PULL_IDLE_TIMEOUT_SEC);
  // Ollama is silent while it verifies a large blob's digest, so the default is
  // generous; the floor keeps a typo from aborting every pull.
  return (Number.isFinite(n) && n >= 30 ? Math.min(n, 86_400) : 600) * 1000;
}

/**
 * Ollama's pull stream reports `total`/`completed` PER LAYER, not per pull.
 *
 * Every progress line carries the digest of the blob it is about, and a model is
 * several blobs: the weights, a config, a template, a licence. The old reduction
 * was `if (ev.total > 0) job.totalBytes = ev.total` — it took whichever layer
 * spoke last as the size of the whole download. Replayed against a real
 * `ollama pull llama3.2:1b` stream, the UI went 0% → 50% → 100% → 100% → 100%
 * and finished claiming the model was a 7 695-byte download, because the last
 * layer to report was a 7 KB template. The weights layer's 1.3 GB was overwritten.
 *
 * Summing per digest gives the figure the operator is actually waiting on.
 */
export interface PullTracker {
  layers: Map<string, { total: number; completed: number }>;
  /** Catalog estimate, used ONLY until the daemon states real layer sizes. */
  estimatedTotalBytes: number;
  sawSuccess: boolean;
  phase: string;
  verifying: boolean;
}

export function newPullTracker(estimatedTotalBytes: number): PullTracker {
  return { layers: new Map(), estimatedTotalBytes, sawSuccess: false, phase: "queued", verifying: false };
}

/** Fold one NDJSON event in. Throws when the daemon reports an error. */
export function applyPullEvent(t: PullTracker, ev: any): void {
  if (ev?.error) throw new Error(String(ev.error).slice(0, 300));
  if (typeof ev?.status === "string") {
    t.phase = ev.status.slice(0, 120);
    if (/verif/i.test(ev.status)) t.verifying = true;
    if (/^success$/i.test(ev.status.trim())) t.sawSuccess = true;
  }
  const total = typeof ev?.total === "number" && ev.total > 0 ? ev.total : null;
  const completed = typeof ev?.completed === "number" && ev.completed >= 0 ? ev.completed : null;
  if (total === null && completed === null) return;
  // A progress line without a digest is a single-blob daemon's whole-pull report;
  // give it one stable key so it accumulates rather than being counted twice.
  const key = typeof ev?.digest === "string" && ev.digest ? ev.digest : "__pull__";
  const layer = t.layers.get(key) ?? { total: 0, completed: 0 };
  if (total !== null) layer.total = total;
  if (completed !== null) layer.completed = Math.min(completed, layer.total || completed);
  t.layers.set(key, layer);
}

export function pullTotals(t: PullTracker): { totalBytes: number; downloadedBytes: number; percent: number | null } {
  let totalBytes = 0, downloadedBytes = 0;
  for (const l of t.layers.values()) { totalBytes += l.total; downloadedBytes += l.completed; }
  if (totalBytes === 0) totalBytes = t.estimatedTotalBytes;
  return {
    totalBytes,
    downloadedBytes,
    percent: totalBytes > 0 ? Math.min(100, Math.round((downloadedBytes / totalBytes) * 100)) : null,
  };
}

/**
 * Did the pull actually finish?
 *
 * The stream ending is not the same event as the pull succeeding. `runPull`'s
 * read loop exited on `done` and then set `status: "done"`, `percent: 100`,
 * `phase: "installed"` unconditionally — so a connection dropped halfway through
 * the weights was reported to the operator as an installed model. Replayed: a
 * stream cut at 50% produced
 * `{"downloadedBytes":660541440,"percent":100,"status":"done","phase":"installed"}`.
 *
 * Ollama ends a successful pull with `{"status":"success"}`. That is the signal,
 * and the only one the stream can give.
 *
 * "Every layer it announced is complete" used to be accepted in its place, for
 * daemons that send no success line. It is not the same thing: a stream cut
 * after the FIRST layer finished has announced one layer, all of it complete,
 * while the weights and the manifest were never fetched. So without the success
 * line this returns not-ok, and `runPull` then asks the daemon directly whether
 * the model is installed (confirmInstalled) before believing it.
 */
export function pullCompleted(t: PullTracker): { ok: true } | { ok: false; reason: string } {
  if (t.sawSuccess) return { ok: true };
  const { downloadedBytes, totalBytes, percent } = pullTotals(t);
  return {
    ok: false,
    reason: `the pull stream ended without Ollama reporting success (last phase "${t.phase}", `
      + `${downloadedBytes} of ${totalBytes} bytes${percent === null ? "" : `, ${percent}%`}) — the model is not installed`,
  };
}

const jobs = new Map<string, InstallJob>();
/** Keep finished jobs briefly so the UI can read the final state, then drop them. */
const JOB_RETENTION_MS = 30 * 60 * 1000;
const MAX_JOBS = 64;
const TERMINAL: ReadonlySet<InstallStatus> = new Set(["done", "downloaded", "failed"]);
const JOB_ID_RE = /^pull_[a-z0-9]{6,40}$/;

// ── One slot per tenant, shared by every worker on the host ────────────────
// Each worker process has its own memory, and they all talk to the same Ollama
// daemon. The slot is therefore a file: `<state dir>/<tenant hash>.lock`,
// created with O_EXCL (exactly one creator wins) and holding the owner's pid
// and job id. A lock whose pid is no longer running is stale and is replaced.
// Job state is written beside it, so a progress poll that lands on a different
// worker than the one pulling can still answer.
const here = new Map<string, string>();     // tenantKey -> job id, for slots THIS process holds

function defaultStateDir(): string {
  const uid = typeof process.getuid === "function" ? process.getuid() : 0;
  return path.join(os.tmpdir(), `exsiem-model-pulls-${uid}`);
}

/** The directory, created private — or null when it cannot be trusted or made. */
function usableStateDir(dir: string): string | null {
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const st = fs.lstatSync(dir);
    const uid = typeof process.getuid === "function" ? process.getuid() : st.uid;
    // Someone else's directory, a symlink, or one others can write into is not
    // somewhere to keep a lock another user could forge or remove.
    if (!st.isDirectory() || st.uid !== uid || (st.mode & 0o022) !== 0) return null;
    return dir;
  } catch { return null; }
}

const tenantFile = (dir: string, tenantKey: string) =>
  path.join(dir, `${createHash("sha256").update(tenantKey).digest("hex").slice(0, 32)}.lock`);
const jobFile = (dir: string, id: string) => path.join(dir, `${id}.json`);

function pidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch (e: any) { return e?.code === "EPERM"; }
}

/** Take the tenant's slot. Returns the job id already holding it, or null when it is now ours. */
function takeSlot(dir: string | null, tenantKey: string, jobId: string, tag: string): { heldBy: string; tag: string } | null {
  const mine = here.get(tenantKey);
  if (mine) {
    const j = jobs.get(mine);
    if (j && !j.finishedAt) return { heldBy: mine, tag: j.tag };
    here.delete(tenantKey);
  }
  if (dir) {
    const file = tenantFile(dir, tenantKey);
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        fs.writeFileSync(file, JSON.stringify({ pid: process.pid, jobId, tag, at: Date.now() }), { flag: "wx", mode: 0o600 });
        break;
      } catch (e: any) {
        if (e?.code !== "EEXIST") { log.warn("Could not take the model-pull slot file; this worker's own table still applies", { error: e?.message }); break; }
        let holder: any = null;
        try { holder = JSON.parse(fs.readFileSync(file, "utf8")); } catch { /* unreadable or half-written */ }
        if (holder && pidAlive(Number(holder.pid)) && Number(holder.pid) !== process.pid) {
          return { heldBy: String(holder.jobId ?? ""), tag: String(holder.tag ?? "a model") };
        }
        if (attempt === 1) return { heldBy: String(holder?.jobId ?? ""), tag: String(holder?.tag ?? "a model") };
        // Its owner is gone (or it is ours from a pull that already ended): replace it.
        try { fs.unlinkSync(file); } catch { /* another worker replaced it first; the retry decides */ }
      }
    }
  }
  here.set(tenantKey, jobId);
  return null;
}

function releaseSlot(dir: string | null, tenantKey: string, jobId: string): void {
  if (here.get(tenantKey) === jobId) here.delete(tenantKey);
  if (!dir) return;
  const file = tenantFile(dir, tenantKey);
  try {
    const holder = JSON.parse(fs.readFileSync(file, "utf8"));
    if (holder?.jobId === jobId && Number(holder?.pid) === process.pid) fs.unlinkSync(file);
  } catch { /* not there, or not ours */ }
}

const lastSaved = new Map<string, number>();
function saveJob(dir: string | null, job: InstallJob, force = false): void {
  if (!dir) return;
  const now = Date.now();
  if (!force && now - (lastSaved.get(job.id) ?? 0) < 1000) return;
  lastSaved.set(job.id, now);
  try {
    const tmp = `${jobFile(dir, job.id)}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ ...job, _pid: process.pid, _savedAt: now }), { mode: 0o600 });
    fs.renameSync(tmp, jobFile(dir, job.id));
  } catch (e: any) { log.warn("Could not save model-pull progress for other workers", { error: e?.message }); }
}

/** A job another worker is running, read from the state directory. */
function loadForeignJob(dir: string | null, id: string): InstallJob | null {
  if (!dir || !JOB_ID_RE.test(id)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(jobFile(dir, id), "utf8"));
    const { _pid, _savedAt, ...job } = raw;
    if (typeof job?.id !== "string" || job.id !== id) return null;
    if (job.finishedAt && Date.now() - job.finishedAt > JOB_RETENTION_MS) return null;
    // The worker that was pulling died with the job unfinished: say so, rather
    // than leave the console polling a download nobody is running.
    if (!job.finishedAt && !pidAlive(Number(_pid))) {
      return { ...job, status: "failed", error: "The server process running this download stopped. The model is not installed — start it again.", finishedAt: Number(_savedAt) || Date.now() };
    }
    return job as InstallJob;
  } catch { return null; }
}

function prune(dir: string | null): void {
  const now = Date.now();
  for (const [id, j] of jobs) {
    if (j.finishedAt && now - j.finishedAt > JOB_RETENTION_MS) { jobs.delete(id); lastSaved.delete(id); }
  }
  if (jobs.size > MAX_JOBS) {
    // Oldest finished first; a running job is never evicted.
    const evictable = [...jobs.values()].filter((j) => j.finishedAt).sort((a, b) => a.startedAt - b.startedAt);
    for (const j of evictable.slice(0, jobs.size - MAX_JOBS)) jobs.delete(j.id);
  }
  if (!dir) return;
  try {
    for (const name of fs.readdirSync(dir)) {
      if (!name.endsWith(".json")) continue;
      const f = path.join(dir, name);
      try { if (now - fs.statSync(f).mtimeMs > JOB_RETENTION_MS * 2) fs.unlinkSync(f); } catch { /* gone already */ }
    }
  } catch { /* nothing to prune */ }
}

let stateDirOverride: string | null | undefined;
function stateDir(): string | null {
  return stateDirOverride === undefined ? usableStateDir(defaultStateDir()) : (stateDirOverride === null ? null : usableStateDir(stateDirOverride));
}

export function getInstallJob(id: string, tenantId: string | null): InstallJob | null {
  const j = jobs.get(id) ?? loadForeignJob(stateDir(), String(id));
  // A job id must not be a cross-tenant read. Same shape as a 404 for a
  // nonexistent id, so an id cannot be probed for existence either.
  if (!j || (j.tenantId ?? null) !== (tenantId ?? null)) return null;
  return j;
}

export function listInstallJobs(tenantId: string | null): InstallJob[] {
  return [...jobs.values()]
    .filter((j) => (j.tenantId ?? null) === (tenantId ?? null))
    .sort((a, b) => b.startedAt - a.startedAt);
}

export interface StartInstallResult {
  ok: boolean;
  job?: InstallJob;
  /** Machine-readable refusal, so the route can pick the right status code. */
  error?: "not_in_catalog" | "no_ollama" | "already_running";
  message?: string;
}

export interface InstallDeps {
  newId?: () => string;
  /** Finds the local daemon. The endpoint is never taken from a request. */
  discover?: () => Promise<{ endpoint: string } | null>;
  /**
   * Registers the pulled model for the tenant and resolves ONLY once its row
   * has been read back. Throws otherwise. Absent: nothing can register, and the
   * job ends `downloaded`.
   */
  register?: (tenantId: string, tag: string) => Promise<void>;
  idleTimeoutMs?: number;
}

const newJobId = () => `pull_${Math.random().toString(36).slice(2, 10)}${Date.now().toString(36)}`;

/**
 * Begin a pull. Returns as soon as the job is registered — the download runs in the
 * background and is polled through getInstallJob.
 */
export async function startModelInstall(
  tag: string,
  tenantId: string | null,
  deps: InstallDeps = {},
): Promise<StartInstallResult> {
  const dir = stateDir();
  prune(dir);

  // ALLOWLIST. Exact catalog membership, before anything is contacted.
  const model = catalogModel(String(tag));
  if (!model) {
    log.warn("Refused a model install that is not in the catalog", { tag: String(tag).slice(0, 120), tenantId });
    return { ok: false, error: "not_in_catalog", message: `"${String(tag).slice(0, 120)}" is not a model ExSIEM offers to install.` };
  }

  // The slot is taken HERE, synchronously, before the first await. Discovery
  // used to be awaited between the "is one running?" check and the
  // reservation, so two requests arriving together both saw no pull and both
  // started one.
  const tenantKey = tenantId ?? "__platform__";
  const job: InstallJob = {
    id: (deps.newId ?? newJobId)(), tag: model.tag, tenantId: tenantId ?? null,
    status: "queued", percent: null, downloadedBytes: 0,
    totalBytes: Math.round(model.downloadGb * 1e9), phase: "queued",
    registration: "pending", startedAt: Date.now(),
  };
  const held = takeSlot(dir, tenantKey, job.id, job.tag);
  if (held) {
    return { ok: false, error: "already_running", message: `A pull of ${held.tag} is already in progress.` };
  }
  // Recorded before the await too: the slot check reads this table to tell a
  // live reservation of ours from a leftover one.
  jobs.set(job.id, job);

  // The endpoint is DISCOVERED, never supplied by the caller.
  let ollama: { endpoint: string } | null = null;
  try { ollama = await (deps.discover ?? discoverOllama)(); }
  catch (e: any) { log.warn("Ollama discovery threw", { error: e?.message }); }
  if (!ollama) {
    jobs.delete(job.id);
    releaseSlot(dir, tenantKey, job.id);
    return { ok: false, error: "no_ollama", message: "Ollama was not detected on this host, so there is nothing to pull into." };
  }

  saveJob(dir, job, true);
  void runPull(job, ollama.endpoint, tenantKey, dir, deps);
  return { ok: true, job };
}

/** Does the daemon itself list exactly this model? */
export async function confirmInstalled(endpoint: string, tag: string): Promise<boolean> {
  const want = new Set([tag, tag.includes(":") ? tag : `${tag}:latest`]);
  const resp = await fetch(`${endpoint}/api/tags`, { signal: AbortSignal.timeout(10_000), redirect: "error" });
  if (!resp.ok) throw new Error(`Ollama returned ${resp.status} when asked which models are installed`);
  const data = await resp.json() as { models?: Array<{ name?: string; model?: string }> };
  return (data.models ?? []).some((m) => want.has(String(m?.name ?? "")) || want.has(String(m?.model ?? "")));
}

/** Register a pulled model, recording exactly what happened. Never throws. */
async function registerJob(job: InstallJob, deps: InstallDeps): Promise<void> {
  if (!job.tenantId) {
    job.registration = "skipped";
    job.registrationError = "No tenant was selected, so there was nothing to register the model for. Select a tenant and register it from the AI models page.";
    return;
  }
  if (!deps.register) {
    job.registration = "skipped";
    job.registrationError = "This server has no model registration configured.";
    return;
  }
  try {
    await deps.register(job.tenantId, job.tag);
    job.registration = "done";
    delete job.registrationError;
  } catch (err: any) {
    job.registration = "failed";
    job.registrationError = String(err?.message ?? err).slice(0, 300);
  }
}

async function runPull(job: InstallJob, endpoint: string, tenantKey: string, dir: string | null, deps: InstallDeps): Promise<void> {
  const idleMs = deps.idleTimeoutMs ?? pullIdleTimeoutMs();
  const abort = new AbortController();
  let idle: NodeJS.Timeout | null = null;
  let idledOut = false;
  // Reset by every chunk the daemon sends. A slow pull keeps sending progress
  // and never trips this; a connection that stays open and says nothing does.
  const touch = () => {
    if (idle) clearTimeout(idle);
    idle = setTimeout(() => { idledOut = true; abort.abort(); }, idleMs);
    idle.unref?.();
  };
  try {
    job.status = "downloading";
    job.phase = "pulling manifest";
    touch();
    // Plain fetch, not guardedFetch: the target is the locally discovered Ollama
    // daemon, which is loopback by design and which guardedFetch would refuse.
    const resp = await fetch(`${endpoint}/api/pull`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: job.tag, stream: true }),
      redirect: "error",
      signal: abort.signal,
    });
    if (!resp.ok || !resp.body) {
      throw new Error(`Ollama returned ${resp.status} for the pull of ${job.tag}`);
    }

    // NDJSON: one JSON object per line, each a progress report.
    const tracker = newPullTracker(job.totalBytes);
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      touch();
      buf += decoder.decode(value, { stream: true });
      let nl: number;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        let ev: any;
        try { ev = JSON.parse(line); } catch { continue; }
        applyPullEvent(tracker, ev);
        const totals = pullTotals(tracker);
        job.phase = tracker.phase;
        if (tracker.verifying) job.status = "verifying";
        job.totalBytes = totals.totalBytes;
        job.downloadedBytes = totals.downloadedBytes;
        job.percent = totals.percent;
        saveJob(dir, job);
      }
    }
    if (idle) { clearTimeout(idle); idle = null; }

    // The stream ending is not the pull succeeding. Without the daemon's own
    // success line, believe it only if the daemon lists the model when asked.
    const finished = pullCompleted(tracker);
    if (!finished.ok) {
      let listed = false;
      try { listed = await confirmInstalled(endpoint, job.tag); }
      catch (e: any) { throw new Error(`${finished.reason} (and asking Ollama whether it is installed failed: ${String(e?.message ?? e).slice(0, 120)})`); }
      if (!listed) throw new Error(finished.reason);
      log.info("Pull stream ended without a success line; Ollama lists the model, so it is installed", { tag: job.tag });
    }

    // Downloaded. It is not "done" until the tenant's model row exists.
    job.percent = 100;
    job.status = "registering";
    job.phase = "registering the model";
    saveJob(dir, job, true);
    await registerJob(job, deps);
    if (job.registration === "done") {
      job.status = "done";
      job.phase = "installed";
      log.info("Model pull completed and registered", { tag: job.tag, tenantId: job.tenantId, bytes: job.downloadedBytes });
    } else {
      job.status = "downloaded";
      job.phase = "downloaded, not registered";
      log.warn("Model pulled but not registered", { tag: job.tag, tenantId: job.tenantId, registration: job.registration, error: job.registrationError });
    }
    job.finishedAt = Date.now();
  } catch (err: any) {
    job.status = "failed";
    job.registration = "skipped";
    job.error = idledOut
      ? `Ollama sent nothing for ${Math.round(idleMs / 1000)} seconds, so the pull was stopped. The model is not installed — start it again (a pull resumes from what was already fetched).`
      : String(err?.message ?? err).slice(0, 300);
    job.finishedAt = Date.now();
    log.warn("Model pull failed", { tag: job.tag, tenantId: job.tenantId, error: job.error });
  } finally {
    if (idle) clearTimeout(idle);
    saveJob(dir, job, true);
    releaseSlot(dir, tenantKey, job.id);
  }
}

/**
 * Register again a model that was downloaded but not registered — without
 * downloading it again. Only for a job that ended `downloaded`, read by the
 * tenant that owns it, on the worker that ran it.
 */
export async function retryRegistration(
  id: string,
  tenantId: string | null,
  deps: InstallDeps = {},
): Promise<{ ok: boolean; job?: InstallJob; error?: "not_found" | "not_retryable"; message?: string }> {
  const job = jobs.get(id);
  if (!job || (job.tenantId ?? null) !== (tenantId ?? null)) {
    // Not this worker's job (or not this tenant's): nothing here can retry it.
    return getInstallJob(id, tenantId)
      ? { ok: false, error: "not_retryable", message: "This download was run by another server process. Use Discover models on the AI models page to register it." }
      : { ok: false, error: "not_found" };
  }
  if (job.status !== "downloaded") return { ok: false, error: "not_retryable", message: `This install is ${job.status}; there is no registration to retry.` };
  job.status = "registering";
  await registerJob(job, deps);
  job.status = job.registration === "done" ? "done" : "downloaded";
  job.phase = job.registration === "done" ? "installed" : "downloaded, not registered";
  job.finishedAt = Date.now();
  saveJob(stateDir(), job, true);
  return { ok: true, job };
}

export function isTerminalInstallStatus(s: InstallStatus): boolean { return TERMINAL.has(s); }

/** Test seam: drop all job state. `dir` points the cross-worker state somewhere private (null: memory only). */
export function _resetInstallJobs(dir?: string | null): void {
  jobs.clear();
  here.clear();
  lastSaved.clear();
  stateDirOverride = dir;
}
