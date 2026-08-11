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
 * Progress is read from Ollama's NDJSON pull stream. Jobs live in memory: a pull
 * that is interrupted by a restart is not resumed, and the UI shows it as failed
 * rather than pretending it is still running.
 */

import { catalogModel } from "./aiModelCatalog";
import { discoverOllama } from "./ollamaDiscovery";
import { createChildLogger } from "./logger";

const log = createChildLogger("ai-model-installer");

export type InstallStatus = "queued" | "downloading" | "verifying" | "done" | "failed";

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
  startedAt: number;
  finishedAt?: number;
}

const jobs = new Map<string, InstallJob>();
/** One pull at a time per tenant: concurrent multi-GB downloads help nobody. */
const activeByTenant = new Map<string, string>();
/** Keep finished jobs briefly so the UI can read the final state, then drop them. */
const JOB_RETENTION_MS = 30 * 60 * 1000;
const MAX_JOBS = 64;

function prune(): void {
  const now = Date.now();
  for (const [id, j] of jobs) {
    if (j.finishedAt && now - j.finishedAt > JOB_RETENTION_MS) jobs.delete(id);
  }
  if (jobs.size > MAX_JOBS) {
    // Oldest finished first; a running job is never evicted.
    const evictable = [...jobs.values()].filter((j) => j.finishedAt).sort((a, b) => a.startedAt - b.startedAt);
    for (const j of evictable.slice(0, jobs.size - MAX_JOBS)) jobs.delete(j.id);
  }
}

export function getInstallJob(id: string, tenantId: string | null): InstallJob | null {
  const j = jobs.get(id);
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

/**
 * Begin a pull. Returns as soon as the job is registered — the download runs in the
 * background and is polled through getInstallJob.
 */
export async function startModelInstall(
  tag: string,
  tenantId: string | null,
  deps: { newId: () => string } = { newId: () => `pull_${Math.random().toString(36).slice(2, 10)}${Date.now().toString(36)}` },
): Promise<StartInstallResult> {
  prune();

  // ALLOWLIST. Exact catalog membership, before anything is contacted.
  const model = catalogModel(String(tag));
  if (!model) {
    log.warn("Refused a model install that is not in the catalog", { tag: String(tag).slice(0, 120), tenantId });
    return { ok: false, error: "not_in_catalog", message: `"${String(tag).slice(0, 120)}" is not a model ExSIEM offers to install.` };
  }

  const tenantKey = tenantId ?? "__platform__";
  const running = activeByTenant.get(tenantKey);
  if (running) {
    const j = jobs.get(running);
    if (j && !j.finishedAt) {
      return { ok: false, error: "already_running", message: `A pull of ${j.tag} is already in progress.` };
    }
    activeByTenant.delete(tenantKey);
  }

  // The endpoint is DISCOVERED, never supplied by the caller.
  const ollama = await discoverOllama();
  if (!ollama) {
    return { ok: false, error: "no_ollama", message: "Ollama was not detected on this host, so there is nothing to pull into." };
  }

  const job: InstallJob = {
    id: deps.newId(), tag: model.tag, tenantId: tenantId ?? null,
    status: "queued", percent: null, downloadedBytes: 0,
    totalBytes: Math.round(model.downloadGb * 1e9), phase: "queued", startedAt: Date.now(),
  };
  jobs.set(job.id, job);
  activeByTenant.set(tenantKey, job.id);

  void runPull(job, ollama.endpoint, tenantKey);
  return { ok: true, job };
}

async function runPull(job: InstallJob, endpoint: string, tenantKey: string): Promise<void> {
  try {
    job.status = "downloading";
    job.phase = "pulling manifest";
    // Plain fetch, not guardedFetch: the target is the locally discovered Ollama
    // daemon, which is loopback by design and which guardedFetch would refuse.
    const resp = await fetch(`${endpoint}/api/pull`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: job.tag, stream: true }),
      redirect: "error",
    });
    if (!resp.ok || !resp.body) {
      throw new Error(`Ollama returned ${resp.status} for the pull of ${job.tag}`);
    }

    // NDJSON: one JSON object per line, each a progress report.
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      let nl: number;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        let ev: any;
        try { ev = JSON.parse(line); } catch { continue; }
        if (ev.error) throw new Error(String(ev.error).slice(0, 300));
        if (typeof ev.status === "string") {
          job.phase = ev.status.slice(0, 120);
          if (/verif/i.test(ev.status)) job.status = "verifying";
        }
        if (typeof ev.total === "number" && ev.total > 0) job.totalBytes = ev.total;
        if (typeof ev.completed === "number") job.downloadedBytes = ev.completed;
        if (job.totalBytes > 0) {
          job.percent = Math.min(100, Math.round((job.downloadedBytes / job.totalBytes) * 100));
        }
      }
    }

    job.status = "done";
    job.percent = 100;
    job.phase = "installed";
    job.finishedAt = Date.now();
    log.info("Model pull completed", { tag: job.tag, tenantId: job.tenantId });
  } catch (err: any) {
    job.status = "failed";
    job.error = String(err?.message ?? err).slice(0, 300);
    job.finishedAt = Date.now();
    log.warn("Model pull failed", { tag: job.tag, tenantId: job.tenantId, error: job.error });
  } finally {
    if (activeByTenant.get(tenantKey) === job.id) activeByTenant.delete(tenantKey);
  }
}

/** Test seam: drop all job state. */
export function _resetInstallJobs(): void {
  jobs.clear();
  activeByTenant.clear();
}
