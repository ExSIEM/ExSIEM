/**
 * An enabled model is not a ready model.
 *
 * Release report EXSIEM-120-02 (2026-12-27). The installer used to start a
 * stand-in "mock AI" on 127.0.0.1:11435 that answered as `gpt-4o`. That service
 * was retired — unit, process, file and the .env setting — but the MODEL ROW it
 * had been registered under stayed in `ai_models`, enabled. After the upgrade:
 *
 *   - nothing listened on 11435; every background analysis tried it anyway
 *     (27 connection errors in the report's steady-state window);
 *   - /api/system/status counted the row and the home screen said
 *     "1/1 inference ready" and "1 model ready".
 *
 * Two fixes live here.
 *
 * 1. `retireMockAiRegistrations` disables that one registration at boot: a row
 *    with the stand-in's exact signature (type `local`, name `gpt-4o`, endpoint
 *    loopback:11435) AND nothing answering on the port. A server of the
 *    operator's own on 11435 answers, so it is left alone; so is any row that
 *    differs in name, type or address. The row is disabled, not deleted, and
 *    its description says why — an operator who really did mean it can turn it
 *    back on.
 *
 * 2. `modelReadiness` separates enabled from reachable. A model with an
 *    endpoint is "ready" when its host and port accept a connection: one TCP
 *    connect, bounded at 1.5 s, cached for a minute per endpoint — never a
 *    model call. A hosted model with no endpoint of its own cannot be checked
 *    without spending the operator's money, so it is counted as ready when
 *    enabled and reported as `unverified`.
 *
 * tests/a-summary-follows-the-outcome.test.ts
 */
import net from "node:net";

export interface ModelRow { id?: string; name?: string | null; modelType?: string | null; endpoint?: string | null; isEnabled?: boolean | null }

export type Reach = { ok: true } | { ok: false; reason: string };
type Probe = (host: string, port: number, timeoutMs: number) => Promise<Reach>;

/** One bounded TCP connect. Resolves; never throws. */
export const tcpProbe: Probe = (host, port, timeoutMs) => new Promise((resolve) => {
  let done = false;
  const finish = (r: Reach) => { if (done) return; done = true; socket.destroy(); resolve(r); };
  const socket = net.connect({ host, port });
  socket.setTimeout(timeoutMs, () => finish({ ok: false, reason: `no answer from ${host}:${port} in ${timeoutMs} ms` }));
  socket.once("connect", () => finish({ ok: true }));
  socket.once("error", (e: any) => finish({ ok: false, reason: e?.code === "ECONNREFUSED" ? `nothing is listening on ${host}:${port}` : `${host}:${port} — ${String(e?.code ?? e?.message ?? e)}` }));
});

/** host and port of a model endpoint, or null when it has none of its own. */
export function endpointAddress(endpoint: string | null | undefined): { host: string; port: number } | null {
  if (!endpoint || !/^https?:\/\//i.test(endpoint)) return null;
  try {
    const u = new URL(endpoint);
    const port = u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80;
    return u.hostname ? { host: u.hostname.replace(/^\[|\]$/g, ""), port } : null;
  } catch { return null; }
}

const PROBE_TIMEOUT_MS = 1_500;
const CACHE_MS = 60_000;
const CACHE_MAX = 500;
const cache = new Map<string, { at: number; reach: Reach }>();

async function reachOf(endpoint: string, probe: Probe, now: number): Promise<Reach | null> {
  const addr = endpointAddress(endpoint);
  if (!addr) return null;
  const key = `${addr.host}:${addr.port}`;
  const hit = cache.get(key);
  if (hit && now - hit.at < CACHE_MS) return hit.reach;
  const reach = await probe(addr.host, addr.port, PROBE_TIMEOUT_MS);
  if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value as string);
  cache.set(key, { at: now, reach });
  return reach;
}

export interface Readiness {
  total: number;
  /** Switched on. */
  enabled: number;
  /** Switched on and — where it can be checked — reachable. */
  ready: number;
  /** Enabled, reachable not checked (a hosted model with no endpoint of its own). */
  unverified: number;
  /** Enabled models whose endpoint did not accept a connection, with the reason. */
  unreachable: Array<{ name: string; reason: string }>;
}

export async function modelReadiness(models: readonly ModelRow[], opts: { probe?: Probe; now?: number } = {}): Promise<Readiness> {
  const probe = opts.probe ?? tcpProbe, now = opts.now ?? Date.now();
  const enabled = models.filter((m) => m.isEnabled === true);
  const out: Readiness = { total: models.length, enabled: enabled.length, ready: 0, unverified: 0, unreachable: [] };
  const reaches = await Promise.all(enabled.map((m) => reachOf(String(m.endpoint ?? ""), probe, now)));
  enabled.forEach((m, i) => {
    const r = reaches[i];
    if (r === null) { out.ready++; out.unverified++; }
    else if (r.ok) out.ready++;
    else out.unreachable.push({ name: String(m.name ?? "model"), reason: r.reason });
  });
  return out;
}

/** For tests: forget cached probe results. */
export function _resetReadinessCacheForTest(): void { cache.clear(); }

const MOCK_ENDPOINT = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\]):11435(?:\/v1)?\/?$/i;
export const MOCK_RETIRED_NOTE = "Disabled by ExSIEM: this was the installer's retired stand-in AI (127.0.0.1:11435), and nothing answers there.";

/** True for a registration carrying the retired stand-in's exact signature. */
export function isMockAiRegistration(m: ModelRow): boolean {
  return m.isEnabled === true && String(m.modelType ?? "") === "local" && String(m.name ?? "") === "gpt-4o" && MOCK_ENDPOINT.test(String(m.endpoint ?? "").trim());
}

/**
 * Disable every enabled registration of the retired stand-in whose port no
 * longer answers. Returns the ids it disabled. `disable` performs the write.
 */
export async function retireMockAiRegistrations(
  models: readonly ModelRow[], disable: (id: string, note: string) => Promise<void>, probe: Probe = tcpProbe,
): Promise<string[]> {
  const retired: string[] = [];
  for (const m of models) {
    if (!m.id || !isMockAiRegistration(m)) continue;
    const addr = endpointAddress(m.endpoint);
    if (!addr) continue;
    const reach = await probe(addr.host, addr.port, PROBE_TIMEOUT_MS);
    if (reach.ok) continue; // something answers there: it is the operator's, and it stays
    await disable(m.id, MOCK_RETIRED_NOTE);
    retired.push(m.id);
  }
  return retired;
}
