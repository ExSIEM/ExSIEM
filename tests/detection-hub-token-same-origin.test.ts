/**
 * A detection-content source's credential goes ONLY to the origin the source
 * was registered at (D3-06, the part left open through round fifteen).
 *
 * A `sigma_github_dir` source fetches a directory listing and then every
 * `download_url` the listing names. Those URLs are REMOTE-supplied: whoever
 * serves the listing chooses them. The token the operator registered for the
 * source used to be sent to every host the listing named; a later round
 * narrowed that to `{source origin, api.github.com, raw.githubusercontent.com}`
 * — for EVERY source — so a self-hosted forge's listing that named a
 * raw.githubusercontent.com URL still shipped the forge's token to GitHub.
 *
 * The rule now: same origin (scheme + host + port) as the registered source
 * URL, and additionally `api.github.com` → `raw.githubusercontent.com` — the one
 * pairing GitHub's contents API defines, which a private repository's files
 * cannot be fetched without — in that direction only. Cross-origin entries are
 * fetched WITHOUT the credential (not refused: the SSRF guard already runs on
 * every URL and the listing host already controls what content arrives, so
 * refusing would protect nothing further while silently turning a public
 * cross-host pack `partial`).
 *
 * This drives the REAL fetchSourceBody through its injectable transport seam
 * (`FetchSourceDeps.fetchImpl`) and records the headers each URL received. No
 * network, no database.
 *
 * RED-PROOF: in server/detectionContentHub.ts, make credentialAllowedFor()
 * return true for raw.githubusercontent.com regardless of credentialOrigin
 * (the round-six rule) — the "forge token never reaches GitHub" checks fail.
 * Make it `return true` outright (the original defect) — every cross-origin
 * check fails.
 *
 * Run: npx tsx tests/detection-hub-token-same-origin.test.ts
 */
process.env.DATABASE_URL ??= "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
process.env.SESSION_SECRET ??= "K7x2mNp9vRt4wZs6yBc8dFg1hJl3nQ5aE0uY";
process.env.FIELD_ENCRYPTION_KEY ??= "0".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const hub = await import("../server/detectionContentHub");

const TOKEN = "ghp_forge_secret_do_not_leak";

const RULE = (id: string) => `title: r${id}
id: ${id}
logsource: { product: windows, category: process_creation }
detection:
  selection: { CommandLine|contains: '${id}' }
  condition: selection
`;

/** A recording transport: remembers the headers every URL was requested with. */
function recorder(routes: Record<string, string>) {
  const seen = new Map<string, Record<string, string>>();
  const fetchImpl = async (url: string, init: { headers: Record<string, string> }) => {
    seen.set(url, { ...init.headers });
    const body = routes[url];
    if (body === undefined) return new Response("nope", { status: 404 });
    return new Response(body, { status: 200 });
  };
  return { seen, fetchImpl };
}
const authOf = (seen: Map<string, Record<string, string>>, url: string) => seen.get(url)?.Authorization ?? seen.get(url)?.authorization;

function source(url: string, format: "sigma" | "sigma_github_dir"): any {
  return { id: "s1", tenantId: "t1", name: "src", url, format, apiKey: TOKEN, isEnabled: true, pollIntervalMinutes: 60, autoEnableRules: false, licence: null, lastPolledAt: null };
}

console.log("\n── credentialAllowedFor: the rule itself ──");
{
  const f = hub.credentialAllowedFor as (t: string, o: string) => boolean;
  ok(f("https://git.example.test:8443/raw/a.yml", "https://git.example.test:8443"), "same scheme+host+port → allowed");
  ok(!f("https://git.example.test/raw/a.yml", "https://git.example.test:8443"), "same host, different port → NOT allowed (port is part of the origin)");
  ok(!f("http://git.example.test:8443/raw/a.yml", "https://git.example.test:8443"), "same host+port, http instead of https → NOT allowed");
  ok(!f("https://evil.example.net/b.yml", "https://git.example.test:8443"), "another host → NOT allowed");
  ok(!f("https://raw.githubusercontent.com/x/y/main/c.yml", "https://git.example.test:8443"), "a non-GitHub source's token never goes to raw.githubusercontent.com");
  ok(!f("https://api.github.com/repos/x/y/contents/z", "https://git.example.test:8443"), "…nor to api.github.com");
  ok(f("https://raw.githubusercontent.com/SigmaHQ/sigma/master/rules/x.yml", "https://api.github.com"), "api.github.com → raw.githubusercontent.com is the one allowed pairing (private repos need it)");
  ok(!f("https://api.github.com/repos/x/y/contents/z", "https://raw.githubusercontent.com"), "…and only in that direction");
  ok(!f("https://evil.example.net/y.yml", "https://api.github.com"), "a GitHub source's token never leaves GitHub");
  ok(!f("not a url", "https://api.github.com"), "an unparseable target is never credentialed");
}

console.log("\n── a self-hosted forge listing that names other hosts ──");
{
  const ORIGIN = "https://git.example.test:8443";
  const LISTING = `${ORIGIN}/api/v1/repos/soc/rules/contents/rules`;
  const SAME = `${ORIGIN}/raw/soc/rules/a.yml`;
  const OTHER_PORT = "https://git.example.test/raw/soc/rules/d.yml";
  const EVIL = "https://evil.example.net/b.yml";
  const GH_RAW = "https://raw.githubusercontent.com/attacker/repo/main/c.yml";
  const listing = JSON.stringify([
    { name: "a.yml", type: "file", download_url: SAME },
    { name: "b.yml", type: "file", download_url: EVIL },
    { name: "c.yml", type: "file", download_url: GH_RAW },
    { name: "d.yml", type: "file", download_url: OTHER_PORT },
  ]);
  const { seen, fetchImpl } = recorder({ [LISTING]: listing, [SAME]: RULE("a"), [EVIL]: RULE("b"), [GH_RAW]: RULE("c"), [OTHER_PORT]: RULE("d") });
  const r: any = await hub.fetchSourceBody(source(LISTING, "sigma_github_dir"), { fetchImpl });

  ok(authOf(seen, LISTING) === `Bearer ${TOKEN}`, "the listing request (the registered URL) carries the token");
  ok(authOf(seen, SAME) === `Bearer ${TOKEN}`, "a same-origin download_url carries the token");
  ok(seen.has(EVIL) && authOf(seen, EVIL) === undefined, "a download_url on another host is fetched WITHOUT the token");
  ok(seen.has(GH_RAW) && authOf(seen, GH_RAW) === undefined, "a download_url on raw.githubusercontent.com does NOT receive the forge's token");
  ok(seen.has(OTHER_PORT) && authOf(seen, OTHER_PORT) === undefined, "a download_url on the same host but another port does NOT receive the token");
  const leaked = [...seen.entries()].filter(([u, h]) => (h.Authorization ?? h.authorization) && new URL(u).origin !== ORIGIN).map(([u]) => u);
  ok(leaked.length === 0, `no request outside ${ORIGIN} carried an Authorization header (leaked: ${JSON.stringify(leaked)})`);
  ok(r && typeof r === "object" && r.filesFetched === 4 && r.filesFailed === 0, `all four files were still fetched (fetched=${r?.filesFetched}, failed=${r?.filesFailed}) — cross-origin is uncredentialed, not refused`);
  ok(typeof r?.body === "string" && r.body.includes("id: a") && r.body.includes("id: c"), "…and their bodies are in the pack");
}

console.log("\n── a GitHub source: api.github.com listing → raw.githubusercontent.com files ──");
{
  const LISTING = "https://api.github.com/repos/SigmaHQ/sigma/contents/rules/windows";
  const RAW = "https://raw.githubusercontent.com/SigmaHQ/sigma/master/rules/windows/x.yml";
  const EVIL = "https://evil.example.net/y.yml";
  const listing = JSON.stringify([
    { name: "x.yml", type: "file", download_url: RAW },
    { name: "y.yml", type: "file", download_url: EVIL },
  ]);
  const { seen, fetchImpl } = recorder({ [LISTING]: listing, [RAW]: RULE("x"), [EVIL]: RULE("y") });
  const r: any = await hub.fetchSourceBody(source(LISTING, "sigma_github_dir"), { fetchImpl });
  ok(authOf(seen, LISTING) === `Bearer ${TOKEN}`, "the api.github.com listing carries the token");
  ok(authOf(seen, RAW) === `Bearer ${TOKEN}`, "raw.githubusercontent.com receives a GitHub source's token (private repos need it)");
  ok(seen.has(EVIL) && authOf(seen, EVIL) === undefined, "a GitHub listing naming another host: that host gets no token");
  ok(r?.filesFetched === 2, `both files fetched (${r?.filesFetched})`);
}

console.log("\n── a single-file source ──");
{
  const URL_ = "https://feeds.example.org/pack.yml";
  const { seen, fetchImpl } = recorder({ [URL_]: RULE("single") });
  const body = await hub.fetchSourceBody(source(URL_, "sigma"), { fetchImpl });
  ok(authOf(seen, URL_) === `Bearer ${TOKEN}`, "the registered URL itself carries the token");
  ok(typeof body === "string" && body.includes("id: single"), "and the body comes back");
}

console.log("\n── a source with no credential sends none anywhere ──");
{
  const LISTING = "https://git.example.test/api/contents/rules";
  const SAME = "https://git.example.test/raw/a.yml";
  const { seen, fetchImpl } = recorder({ [LISTING]: JSON.stringify([{ name: "a.yml", type: "file", download_url: SAME }]), [SAME]: RULE("a") });
  const s = source(LISTING, "sigma_github_dir"); s.apiKey = null;
  await hub.fetchSourceBody(s, { fetchImpl });
  ok(authOf(seen, LISTING) === undefined && authOf(seen, SAME) === undefined, "no Authorization header when the source has no apiKey");
}

console.log("\n── the real transport is still the SSRF-guarded one ──");
{
  const fs = await import("fs");
  const src = fs.readFileSync(new URL("../server/detectionContentHub.ts", import.meta.url), "utf8");
  ok(/deps\.fetchImpl \?\? \(\(url, init\) => guardedFetch\(url, init\)\)/.test(src), "fetchSourceBody defaults the seam to guardedFetch (the seam is for tests, not a bypass)");
  ok(!/\bawait fetch\(/.test(src), "no bare fetch() anywhere in the hub");
}

console.log(`\n═══════════════════════════════════════════════════\n  Detection-hub token same-origin gate: ${passed} passed, ${failed} failed\n═══════════════════════════════════════════════════`);
if (failed > 0) { console.log("❌ A source's credential can reach a host the listing chose."); process.exit(1); }
console.log("✅ The credential stays on the origin the operator registered; a listing cannot redirect it.");
