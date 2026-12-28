import { QueryClient, QueryFunction } from "@tanstack/react-query";
import { withServerAdvice } from "./serverAdvice";

// ── Superadmin tenant view ────────────────────────────────────────────────
// Superadmins may view a specific tenant or aggregate across all tenants.
// The choice is persisted and sent as a header on every request; the server
// (enforceTenantIsolation) honors it only for superadmins. Empty string means
// "my own tenant" (the default — single-admin deployments just work).
const SELECTED_TENANT_KEY = "exsiem-selected-tenant";

export function getSelectedTenant(): string {
  try { return localStorage.getItem(SELECTED_TENANT_KEY) || ""; } catch { return ""; }
}

export function setSelectedTenant(value: string): void {
  try {
    if (value) localStorage.setItem(SELECTED_TENANT_KEY, value);
    else localStorage.removeItem(SELECTED_TENANT_KEY);
  } catch { /* ignore */ }
  // A switch leaves the aggregated view: it is read from the HOME tenant, and
  // the server refuses the header on a switched request. The toggle reappears
  // wherever the server says the view is available again.
  if (getTenantScope()) { try { localStorage.removeItem(TENANT_SCOPE_KEY); } catch { /* ignore */ } }
  // DROP everything under the previous tenant scope, don't merely invalidate.
  // invalidateQueries marks entries stale but KEEPS their data, so every mounted
  // component keeps rendering the OLD tenant's rows until each refetch lands —
  // cache keys are the request URL alone and carry no tenant, so the same key
  // means different data after a switch. Removing the entries outright shows a
  // loading state instead of another tenant's records — but NOT the auth query:
  // dropping that unmounted the entire app (AppShell, the WebSocket provider,
  // the current page and every bit of in-page state) on every tenant switch.
  queryClient.removeQueries({ predicate: (q) => String(q.queryKey[0] ?? "") !== "/api/auth/user" });
  queryClient.invalidateQueries({ queryKey: ["/api/auth/user"] });
}

/**
 * Forget the tenant selection WITHOUT touching the query cache. A superadmin's
 * choice persisted in localStorage and outlived logout: on a shared workstation
 * the next analyst's every request carried X-Selected-Tenant for a tenant they
 * have no grant for, every data page 403'd, and the switcher that could have
 * fixed it was hidden behind the same 403. Called on logout, login and when
 * the observed identity changes.
 */
export function clearSelectedTenant(): void {
  try { localStorage.removeItem(SELECTED_TENANT_KEY); localStorage.removeItem(TENANT_SCOPE_KEY); } catch { /* ignore */ }
}

// ── Aggregated tenant view (tenant hierarchy, phase 3) ───────────────────────
// A parent tenant's user may read, from their home tenant, their own rows plus
// those of every tenant aggregating to them. The choice is per user on this
// browser and sent as `X-Tenant-Scope: aggregated` on every request; the
// server honours it for reads (the offense queue, alerts, cases, the
// dashboard KPIs, Log Search as a sweep), keeps writes home-scoped, and
// refuses it where it cannot mean that (an API key, a switched view, nothing
// aggregating). Never sent beside the superadmin's "all tenants" view, which
// is already everything.
const TENANT_SCOPE_KEY = "exsiem-tenant-scope";
export const AGGREGATED_SCOPE = "aggregated";

/** "aggregated" while the aggregated view is on for this browser, else "". */
export function getTenantScope(): "" | typeof AGGREGATED_SCOPE {
  try { return localStorage.getItem(TENANT_SCOPE_KEY) === AGGREGATED_SCOPE ? AGGREGATED_SCOPE : ""; } catch { return ""; }
}

/** Turn the aggregated view on or off; drops every cached list, as a tenant switch does. */
export function setTenantScope(mode: "" | typeof AGGREGATED_SCOPE): void {
  if (getTenantScope() === mode) return;
  try {
    if (mode) localStorage.setItem(TENANT_SCOPE_KEY, mode);
    else localStorage.removeItem(TENANT_SCOPE_KEY);
  } catch { /* ignore */ }
  queryClient.removeQueries({ predicate: (q) => String(q.queryKey[0] ?? "") !== "/api/auth/user" });
  void queryClient.invalidateQueries({ queryKey: ["/api/auth/user"] });
  window.dispatchEvent(new Event("exsiem:tenant-scope"));
}

/** Per-viewer conveniences that must not follow a different user onto the same browser. */
const PER_USER_LOCAL_KEYS = ["logSearchHistory", "exsiem:search-recents"];
function clearPerUserLocalState(): void {
  for (const k of PER_USER_LOCAL_KEYS) { try { localStorage.removeItem(k); } catch { /* ignore */ } }
}

/** Adds the selected-tenant header to a header bag when a non-default scope is set. */
function withTenantHeader(headers: Record<string, string>): Record<string, string> {
  const sel = getSelectedTenant();
  if (sel) headers["X-Selected-Tenant"] = sel;
  if (getTenantScope() && sel !== "all" && sel !== "*") headers["X-Tenant-Scope"] = AGGREGATED_SCOPE;
  return headers;
}

/**
 * The server refused the aggregated view for THIS browser's selection (a
 * link changed, the user switched, the estate shrank). Leave the view rather
 * than let every page fail the same way: the toggle reappears where the
 * server says the view is available again. Returns true when it did so.
 */
async function leaveRefusedAggregatedView(res: Response): Promise<boolean> {
  if ((res.status !== 403 && res.status !== 503) || !getTenantScope()) return false;
  let body: any;
  try { body = await res.clone().json(); } catch { return false; }
  if (typeof body?.error !== "string" || !body.error.startsWith("aggregation_")) return false;
  setTenantScope("");
  return true;
}

/**
 * Selected-tenant scope for a transport that CANNOT send headers.
 *
 * A browser `EventSource` takes a URL and nothing else — no header bag — so an
 * SSE client cannot carry `X-Selected-Tenant` the way every fetch here does.
 * The server resolves a superadmin request with no selector to the DEFAULT
 * tenant, so a headerless stream renders Default's events while the shell still
 * says Tenant B is selected: the Threat World Map showed one customer's live
 * attacks under another customer's name (B54-UX-003). This is the third
 * transport to hit the same wall — `window.location.href` downloads and raw
 * FormData uploads got `apiDownload`/`tenantHeaders` for the same reason — so
 * this one gets a named helper too, rather than a fourth open-coded copy.
 *
 * `?tenantId` is an authorization SELECTOR, not an identity claim:
 * enforceTenantIsolation validates its alphabet, honours it only for
 * superadmins, and 403s a normal user who names another tenant. So this grants
 * the caller nothing they did not already have — it only stops a superadmin's
 * stream from silently ignoring the tenant they picked.
 */
export function tenantStreamUrl(path: string): string {
  const sel = getSelectedTenant();
  if (!sel) return path;
  return `${path}${path.includes("?") ? "&" : "?"}tenantId=${encodeURIComponent(sel)}`;
}

/**
 * Header bag for a call that must stay a raw `fetch` — a FormData upload
 * (apiRequest JSON-stringifies its body), or a read that deliberately tolerates
 * a non-OK status (apiRequest throws).
 *
 * Everything else should go through `apiRequest`/`apiJson`, which add this plus
 * a request timeout. Any /api call that carries neither is scoped to whatever
 * tenant the SESSION belongs to, so while a superadmin has another tenant
 * selected the page renders the wrong tenant's records under the right tenant's
 * name — silently, because both requests succeed.
 */
export function tenantHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return withTenantHeader({ "X-Requested-With": "XMLHttpRequest", ...extra });
}

// Human-readable fallback for failed requests. Raw HTTP statusText ("Not Found",
// "Forbidden", "Internal Server Error") is terse and occasionally flashes in the
// UI; map status codes to friendly text instead.
function friendlyStatus(status: number): string {
  if (status === 401) return "Your session has expired. Please sign in again.";
  if (status === 403) return "You don't have permission to perform this action.";
  if (status === 404) return "The requested item could not be found.";
  if (status === 408 || status === 504) return "The request timed out. Please try again.";
  if (status === 409) return "That conflicts with the current state — refresh and try again.";
  if (status === 413) return "That request was too large.";
  if (status === 429) return "Too many requests — please slow down and try again.";
  if (status >= 500) return "The server ran into a problem. Please try again in a moment.";
  if (status >= 400) return "The request couldn't be completed.";
  return "Request failed.";
}

// Bare HTTP reason phrases ("Not Found", "Forbidden", …) read as raw/unfriendly
// even when they arrive in a response body, so treat them like statusText and
// map to a friendly message — while still preferring any *curated* server text.
const REASON_PHRASE = /^(not found|forbidden|unauthorized|bad request|internal server error|service unavailable|conflict|too many requests|method not allowed|gateway timeout|request timeout|payload too large)$/i;

// Prefer a curated server message ({ message } / { error }) — with the
// server's own `suggestion`/`warnings` appended (client/src/lib/serverAdvice.ts);
// otherwise fall back to a friendly status message rather than raw statusText
// or an HTML error page.
async function extractMessage(res: Response): Promise<string> {
  try {
    const j: any = await res.clone().json();
    const m = j?.message || j?.error;
    if (m && typeof m === "string" && !REASON_PHRASE.test(m.trim())) return withServerAdvice(m, j);
    // An action that was RECORDED but did not take effect answers non-2xx with
    // { status: "failed", result } (POST /api/soar/execute's 502). Its reason is
    // `result`, and it cannot move to `message`: in production errorSanitizer
    // replaces a 5xx whose message is over 120 characters with "Internal server
    // error". Without this the SOAR Quick Actions read "try again", not why.
    if (j?.status === "failed" && typeof j?.result === "string" && j.result.trim()) return withServerAdvice(j.result, j);
  } catch { /* body not JSON */ }
  try {
    const t = (await res.text())?.trim();
    if (t && t.length <= 200 && !t.startsWith("<") && !REASON_PHRASE.test(t)) return t;
  } catch { /* ignore */ }
  return friendlyStatus(res.status);
}

async function throwIfResNotOk(res: Response) {
  if (!res.ok) {
    // Keep the `<status>: ` prefix so status-aware checks (isUnauthorizedError)
    // keep working, but use a friendly message for the human-readable part.
    throw new Error(`${res.status}: ${await extractMessage(res)}`);
  }
}

// ── Tenant MFA gate ──────────────────────────────────────────────────────────
// isAuthenticated answers 403 with one of two flags for a session that does
// not satisfy the tenant's MFA policy: `mfaSetupRequired` (the user has no
// second factor enrolled — go enrol one) and `mfaStepUpRequired` (the user is
// enrolled but THIS session has not proven it — a federated login whose IdP
// asserted a password-only context, typically). The step-up page gets `next`
// so the user lands back where they were. When the browser is already on the
// target page the call reports "handled" without navigating: assigning the
// current URL reloads the document, and the page's own data queries would
// then reload it again on every 403, forever.
const MFA_SETUP_PATH = "/mfa-setup";
const MFA_STEP_UP_PATH = "/mfa-setup/step-up";
export const MFA_STEP_UP_MESSAGE = "Two-factor verification is required to continue.";

export function mfaGateTarget(body: any, current: { pathname: string; search: string }): string | null {
  if (body?.mfaStepUpRequired) {
    const here = `${current.pathname}${current.search}`;
    const onGatePage = current.pathname === MFA_SETUP_PATH || current.pathname === MFA_STEP_UP_PATH;
    return onGatePage || here === "/" ? MFA_STEP_UP_PATH : `${MFA_STEP_UP_PATH}?next=${encodeURIComponent(here)}`;
  }
  if (body?.mfaSetupRequired) return MFA_SETUP_PATH;
  return null;
}

/** True when the response was an MFA gate (and navigation, if any, is under way). */
async function redirectForMfaGate(res: Response): Promise<boolean> {
  if (res.status !== 403) return false;
  let body: any;
  try { body = await res.clone().json(); } catch { return false; }
  const target = mfaGateTarget(body, window.location);
  if (!target) return false;
  if (window.location.pathname === target.split("?")[0]) return true;
  window.location.href = target;
  return true;
}

// ── Request timeouts (anti-infinite-spinner) ─────────────────────────────────
// Every fetch below is bounded by an AbortController. Without this, a backend
// that accepts the connection but never responds — a blocked event loop, a
// request queued behind a saturated DB pool, a hung worker — leaves the query
// stuck in `isLoading` FOREVER (the client sets retry:false), so the page spins
// with nothing happening and no error ever surfaces. The server's own pool
// timeouts (5s connect / 30s statement) only fire once a query reaches the DB;
// they can't rescue a response that never comes. These client-side backstops sit
// just ABOVE the server's 30s statement cap so a legitimately-slow query still
// gets to return its own (more informative) error first — the abort only wins
// when the backend truly never answers, turning an eternal spinner into a
// retryable "request timed out" error.
const QUERY_TIMEOUT_MS = 35_000;     // page-data GETs (useQuery); just above the server's 30s statement cap
const MUTATION_TIMEOUT_MS = 120_000; // writes/imports/report-gen may legitimately run long — generous, but still bounded

/**
 * fetch() bounded by a timeout, and composed with an optional caller signal
 * (React Query passes one for cancellation on unmount). A timeout abort is
 * reported as a friendly, retryable error; a caller-initiated abort is re-thrown
 * untouched so React Query can treat it as a normal cancellation, not a failure.
 */
export async function fetchWithTimeout(
  input: string,
  init: RequestInit,
  timeoutMs: number,
  callerSignal?: AbortSignal,
): Promise<Response> {
  const controller = new AbortController();
  const onCallerAbort = () => controller.abort();
  if (callerSignal) {
    if (callerSignal.aborted) controller.abort();
    else callerSignal.addEventListener("abort", onCallerAbort, { once: true });
  }
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(input, { ...init, signal: controller.signal });
  } catch (err: any) {
    // Distinguish OUR timeout from a caller-driven cancellation (unmount /
    // tenant switch): only the former should become a user-visible error.
    if (err?.name === "AbortError" && !callerSignal?.aborted) {
      throw new Error("The request timed out. Please try again.");
    }
    throw err;
  } finally {
    clearTimeout(timer);
    if (callerSignal) callerSignal.removeEventListener("abort", onCallerAbort);
  }
}

export async function apiRequest(
  url: string,
  method: string,
  data?: unknown | undefined,
): Promise<Response> {
  // Mirror apiJson — always send X-Requested-With so the server can
  // distinguish XHR/fetch from a forged cross-origin form post (CSRF defense
  // layered on top of SameSite=Lax cookies).
  const headers: Record<string, string> = withTenantHeader({ "X-Requested-With": "XMLHttpRequest" });
  if (data) headers["Content-Type"] = "application/json";
  const res = await fetchWithTimeout(url, {
    method,
    headers,
    body: data ? JSON.stringify(data) : undefined,
    credentials: "include",
  }, MUTATION_TIMEOUT_MS);

  // MFA-gated session: same redirect a read gets; the write still fails.
  if (await redirectForMfaGate(res)) throw new Error(`403: ${MFA_STEP_UP_MESSAGE}`);
  await leaveRefusedAggregatedView(res);
  await throwIfResNotOk(res);
  return res;
}

/**
 * Safe API helper that properly handles JSON parsing with error handling.
 * Use this instead of apiRequest + .json() pattern which can hang on non-JSON responses.
 * Returns parsed JSON data or null for empty responses (204 No Content).
 */
export async function apiJson<T = unknown>(
  url: string,
  method: string = "GET",
  data?: unknown,
  /**
   * `tenant`: send THIS tenant as the selected one for this request only — for
   * a read about one row of a multi-tenant result, whose tenant is the row's and
   * not the page's selection. The server authorises it exactly as it authorises
   * any selected tenant; this is not a way around that check.
   */
  opts?: { tenant?: string },
): Promise<T> {
  // Always send X-Requested-With on cookie-authed requests. The browser's
  // preflight rules block cross-origin requests from forging custom headers
  // without a CORS preflight, so requiring this on the server (any write
  // method) is a robust CSRF defense layered on top of SameSite=Lax. Cheap
  // here, valuable defense-in-depth on the server side.
  const headers: Record<string, string> = opts?.tenant
    ? { "X-Requested-With": "XMLHttpRequest", "X-Selected-Tenant": opts.tenant }
    : withTenantHeader({ "X-Requested-With": "XMLHttpRequest" });
  if (data) headers["Content-Type"] = "application/json";
  const res = await fetchWithTimeout(url, {
    method,
    headers,
    body: data ? JSON.stringify(data) : undefined,
    credentials: "include",
  }, MUTATION_TIMEOUT_MS);

  // Handle non-OK responses with a curated/friendly message (never raw statusText).
  if (!res.ok) {
    if (await redirectForMfaGate(res)) throw new Error(MFA_STEP_UP_MESSAGE);
    await leaveRefusedAggregatedView(res);
    throw new Error(await extractMessage(res));
  }

  // Handle empty responses (204 No Content or empty body)
  if (res.status === 204) {
    return null as T;
  }

  const contentType = res.headers.get("content-type");
  if (!contentType || !contentType.includes("application/json")) {
    // Not JSON - return null for success responses without JSON body
    return null as T;
  }

  // Parse JSON safely
  try {
    const text = await res.text();
    if (!text || text.trim() === "") {
      return null as T;
    }
    return JSON.parse(text) as T;
  } catch (e) {
    throw new Error(`Failed to parse response: ${e instanceof Error ? e.message : 'Unknown error'}`);
  }
}

/**
 * Tenant-aware multipart upload (B50 audit: raw `fetch(url, { body: formData })`
 * calls carried no X-Selected-Tenant, so a superadmin's upload/import performed
 * in Tenant B was silently persisted and processed under the default tenant —
 * CSV imports, security-log uploads, attachments). Content-Type is deliberately
 * NOT set: the browser must generate the multipart boundary itself.
 * Every FormData request to a tenant-scoped endpoint must go through this.
 */
export async function apiUpload<T = unknown>(
  url: string,
  formData: FormData,
  method: string = "POST",
): Promise<T> {
  const res = await fetchWithTimeout(url, {
    method,
    headers: tenantHeaders(),
    body: formData,
    credentials: "include",
  }, MUTATION_TIMEOUT_MS);
  if (!res.ok) throw new Error(await extractMessage(res));
  if (res.status === 204) return null as T;
  const contentType = res.headers.get("content-type");
  if (!contentType || !contentType.includes("application/json")) return null as T;
  try {
    const text = await res.text();
    return text && text.trim() !== "" ? (JSON.parse(text) as T) : (null as T);
  } catch (e) {
    throw new Error(`Failed to parse response: ${e instanceof Error ? e.message : "Unknown error"}`);
  }
}

/**
 * Tenant-aware file download (B50 audit: `window.location.href = url` and raw
 * export fetches cannot carry X-Selected-Tenant, so a Tenant B operator
 * downloaded DEFAULT-tenant MITRE coverage, executive reports and forensic
 * exports — wrong-tenant artifacts presented as successes). Fetches through the
 * tenant-aware transport, then hands the Blob to the browser as a local
 * download. Every tenant-scoped export/download must go through this.
 *
 * `filename` is the fallback name; a server Content-Disposition filename wins.
 */
export async function apiDownload(
  url: string,
  filename: string,
  method: string = "GET",
  data?: unknown,
): Promise<void> {
  const headers = tenantHeaders();
  if (data) headers["Content-Type"] = "application/json";
  const res = await fetchWithTimeout(url, {
    method,
    headers,
    body: data ? JSON.stringify(data) : undefined,
    credentials: "include",
  }, MUTATION_TIMEOUT_MS);
  if (!res.ok) throw new Error(await extractMessage(res));

  const disposition = res.headers.get("content-disposition") || "";
  const m = /filename\*?=(?:UTF-8''|")?([^";]+)"?/i.exec(disposition);
  const name = m?.[1] ? decodeURIComponent(m[1]) : filename;

  const blob = await res.blob();
  const objectUrl = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = objectUrl;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    // Defer revocation a tick so the click's navigation grabs the blob first.
    setTimeout(() => URL.revokeObjectURL(objectUrl), 10_000);
  }
}

type UnauthorizedBehavior = "returnNull" | "throw";
export const getQueryFn: <T>(options: {
  on401: UnauthorizedBehavior;
}) => QueryFunction<T> =
  ({ on401: unauthorizedBehavior }) =>
  async ({ queryKey, signal }) => {
    const res = await fetchWithTimeout(queryKey.join("/") as string, {
      headers: withTenantHeader({}),
      credentials: "include",
    }, QUERY_TIMEOUT_MS, signal);

    // Treat 401 as "not authenticated" so the auth guard redirects to login
    // rather than leaving the browser on an infinite loading screen.
    // B42-P2-03: 429 is NOT an authentication state — grouping it here logged a
    // rate-limited (but fully authenticated) user out. A 429 now falls through
    // to throwIfResNotOk and surfaces as a retryable error (queryRetry backs it
    // off), preserving the session.
    if (unauthorizedBehavior === "returnNull" && res.status === 401) {
      return null;
    }

    // Tenant-enforced MFA: enrol (setup) or prove the factor for this session
    // (step-up). The query answers null while the browser navigates.
    if (await redirectForMfaGate(res)) return null;
    // A refused aggregated view leaves that view (the query is dropped and refetched single-tenant).
    await leaveRefusedAggregatedView(res);

    await throwIfResNotOk(res);
    // A 2xx with a non-JSON body on an API GET is a misrouted response — the
    // SPA HTML fallback answering an /api path, a captive portal, a proxy error
    // page. This used to return null, which flowed to components as "success"
    // data — and `data: x = []` destructuring defaults do NOT apply to null, so
    // 100+ call sites doing `x.map(...)` crashed to the error boundary (or, for
    // AppShell, a white screen). Throwing instead puts the query in a visible,
    // retryable error state and keeps `data` undefined so defaults apply.
    const contentType = res.headers.get("content-type");
    if (!contentType || !contentType.includes("application/json")) {
      if (res.status === 204) return null; // genuine no-content success
      throw new Error("The server returned an unexpected response. Please try again.");
    }
    return await res.json();
  };

// ── Identity-scoped cache lifecycle ──────────────────────────────────────────
// The QueryClient below is a MODULE SINGLETON, mounted above the auth gate in
// App.tsx, and every cache key is the request URL alone — no user id, no tenant.
// Nothing in the app ever cleared it: login only ran
// `invalidateQueries({ queryKey: ["/api/auth/user"] })` and then a wouter
// `setLocation` (a pushState, not a document load).
//
// On a shared SOC workstation that leaked one analyst's tenant to the next. When a
// session ends server-side (idle/absolute expiry, a restart dropping the session
// store, an admin killing sessions), the next navigation refetches
// `["/api/auth/user"]`, gets 401 → null, and the login card renders IN PLACE with
// the entire cache intact. The next analyst signs in on that same tab and, with
// staleTime 5m and refetchOnWindowFocus false, AppShell's `["/api/branding"]` and
// `["/api/offenses"]` and any page they open are served from the previous
// analyst's cache with no network request at all — and are exportable under the
// new session (log-search and the audit log both serialise cached rows to a file).
//
// So: drop every cached response the moment the authenticated identity CHANGES —
// including on the transition to logged-out, which is the earliest safe point.
let observedIdentity: string | null | undefined = undefined; // undefined = not yet observed

/** Stable identity string for a /api/auth/user payload, or null when signed out. */
export function identityOf(user: any): string | null {
  if (!user) return null;
  const id = user.id ?? user.claims?.sub ?? user.userId ?? "";
  const tenant = user.tenantId ?? user.tenant?.id ?? "";
  return `${id}|${tenant}`;
}

/**
 * Called on every observation of the auth query. Clears the cache whenever the
 * identity differs from the last one seen. The FIRST observation only seeds —
 * there is nothing to leak yet, and clearing would cancel the initial page load's
 * in-flight queries. A same-user re-authentication also clears, because role and
 * tenant membership may have changed while the session was gone.
 */
export function syncAuthIdentity(user: any): void {
  const next = identityOf(user);
  if (observedIdentity === undefined) { observedIdentity = next; return; }
  if (observedIdentity === next) return;
  observedIdentity = next;
  // A different person is now signed in on this browser: their predecessor's
  // tenant selection, search history and cached rows must not follow them.
  clearSelectedTenant();
  clearPerUserLocalState();
  queryClient.clear();
}

/** Test hook — forget the observed identity so the next call re-seeds. */
export function _resetObservedIdentity(): void { observedIdentity = undefined; }

// Whether a FAILED query is worth retrying. `retry:false` (the old setting) meant
// ANY transient failure — a request that timed out, a momentary 500, a brief
// network/pool blip — left the page stuck in an error/empty state until the user
// manually refreshed the browser (reported as "the IOC/intelligence pages need a
// refresh every time"). We now retry the failures that a retry can actually fix
// (timeouts, 5xx, network errors) a couple of times with backoff, so they
// self-heal — but fail FAST on client errors (4xx / auth / permission / not
// found), which a retry would never change, and never auto-retry a 401 into a
// redirect loop. Mutations are NOT retried (a write could double-apply).
export function queryRetry(failureCount: number, error: unknown): boolean {
  const m = String((error as any)?.message ?? "");
  // B42-P2-03: a rate limit is TRANSIENT — the one 4xx a retry genuinely fixes.
  // Back it off like a 5xx instead of failing fast (and never treat it as an
  // auth failure — see getQueryFn).
  if (/^429(:|\b)/.test(m) || /Too many requests/i.test(m)) return failureCount < 2;
  // Status-prefixed 4xx (default query fn / apiRequest).
  if (/^4\d\d(:|\b)/.test(m)) return false;
  // apiJson surfaces friendly text without a status prefix — match the 4xx ones so
  // a permission/not-found/expired-session error isn't pointlessly retried.
  if (/session has expired|don't have permission|could not be found|was too large|couldn't be completed/i.test(m)) return false;
  return failureCount < 2; // timeouts, 5xx, network blips → up to 2 retries
}

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      queryFn: getQueryFn({ on401: "throw" }),
      refetchInterval: false,
      refetchOnWindowFocus: false,
      staleTime: 5 * 60 * 1000,
      gcTime: 10 * 60 * 1000,
      retry: queryRetry,
      retryDelay: (attempt) => Math.min(600 * 2 ** attempt, 4000),
    },
    mutations: {
      retry: false,
    },
  },
});
