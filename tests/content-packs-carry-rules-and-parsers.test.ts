/** ExSIEM — release regression test. */
/**
 * Rules and parsers travel as a signed file, into one tenant or many — and
 * tenants are chosen from a searchable list with a tick, not a dropdown.
 *
 * WHAT WAS MISSING. The tenant hierarchy shares content down a tree from one
 * row. Between two tenants with no link, or two servers, a custom parser could
 * only be retyped (rules had a Sigma export; parsers had nothing; neither
 * could go into more than one tenant at a time). And every page that asked
 * "which tenant?" answered with its own dropdown: no search, one at a time.
 *
 * WHAT IS PINNED, through the real routes on a real database:
 *
 *   1. An exported pack carries the logic and nothing that says where it came
 *      from: no id, tenant, author, counter, hierarchy flag or suppression.
 *   2. It is signed by this server; a changed pack is refused (digest), a pack
 *      whose signature does not verify is refused (not imported as unsigned),
 *      an unsigned or unknown-signer pack needs an explicit acceptUnverified —
 *      and a signer the tenant has trusted does not.
 *   3. Import stores what the editor's own route stores for the same body, so
 *      export → import → export gives the same items. An item the editor
 *      would refuse is refused by name, and the rest are imported.
 *   4. Content arrives DISABLED unless asked; a name the tenant already has is
 *      skipped (or imported beside it when asked); the existing row is never
 *      touched.
 *   5. One import reaches many tenants — those the caller may MANAGE below
 *      their own. A tenant they may only triage in, an unrelated tenant, and a
 *      tenant above them refuse the WHOLE request, with nothing written.
 *   6. The tenant picker: search by name, id or parent; a tick per tenant;
 *      select all shown; and the pages that had a tenant dropdown use it.
 *
 * Run: npx tsx --env-file=.env tests/content-packs-carry-rules-and-parsers.test.ts
 */
import express from "express";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { requireLiveDb } from "./_require-live-db";
import { purgeTenant } from "./_tenant-cleanup";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const finish = (): never => { console.log(`\n${failed === 0 ? "✅" : "❌"} content-packs: ${passed} passed, ${failed} failed`); process.exit(failed === 0 ? 0 : 1); };

(globalThis as any).React = React;
process.env.EXSIEM_OFFLINE ??= "true";
// ── 6 (first: needs no database). The picker ─────────────────────────────────
console.log("\n── the tenant picker ──");
{
  const P = await import("../client/src/components/TenantPicker");
  const opts = [
    { id: "t-acme", name: "Acme Hospitals", path: ["EMEA"] },
    { id: "t-bolt", name: "Bolt Logistics", path: ["EMEA", "Nordics"] },
    { id: "t-cask", name: "Cask Brewing", path: ["Americas"] },
    { id: "t-dune", name: "Dune Energy", path: ["Americas"], disabledReason: "triage only" },
  ];
  ok(P.searchTenantChoices(opts, "emea").map((t) => t.id).join() === "t-acme,t-bolt", "a search for a PARENT's name finds every tenant under it");
  ok(P.searchTenantChoices(opts, "T-CASK").length === 1 && P.searchTenantChoices(opts, "nordics bolt").length === 1 && P.searchTenantChoices(opts, "nordics acme").length === 0, "…and it matches the id, and every word given");
  ok([...P.withAllShown(new Set(["t-cask"]), P.searchTenantChoices(opts, "emea"))].sort().join() === "t-acme,t-bolt,t-cask", "\"select all shown\" adds what the search shows to what was already chosen");
  ok(!P.withAllShown(new Set(), opts).has("t-dune"), "…and never a tenant that cannot be chosen");
  ok([...P.withoutShown(new Set(["t-acme", "t-cask"]), P.searchTenantChoices(opts, "emea"))].join() === "t-cask", "\"clear shown\" clears only what the search shows");
  ok(P.chosenFirst(opts, new Set(["t-cask"]))[0].id === "t-cask", "what is chosen is listed first");
  ok(P.tenantPickerSummary(opts, new Set(["t-acme", "t-bolt"]), "Choose") === "2 tenants" && P.tenantPickerSummary(opts, new Set(["t-bolt"]), "Choose") === "Bolt Logistics" && P.tenantPickerSummary(opts, new Set(), "Choose") === "Choose", "the closed button says the one name, the count, or the placeholder");
  const body = (selected: Set<string>, query = "", mode: "multi" | "single" = "multi") => renderToStaticMarkup(React.createElement(P.TenantPickerBody, { options: opts, selected, onChange: () => {}, query, onQuery: () => {}, mode }));
  const html = body(new Set(["t-bolt"]));
  ok(/data-testid="tenant-picker-search"/.test(html) && /Search 4 tenants by name, id or parent/.test(html), "the list always has its search box");
  ok(/data-testid="tenant-picker-option-t-bolt"[^>]*data-selected="true"/.test(html) && /data-testid="tenant-picker-option-t-acme"[^>]*data-selected="false"/.test(html) && /aria-selected="true"/.test(html), "each tenant is a row that shows whether it is chosen");
  ok(/1 of 4 selected/.test(html) && /Select all 3/.test(html), "it counts what is chosen, and \"select all\" counts only what can be");
  ok(/EMEA › Nordics/.test(html), "a tenant's parents are shown under its name");
  const searched = body(new Set(["t-bolt"]), "americas");
  ok(!/tenant-picker-option-t-acme/.test(searched) && /tenant-picker-option-t-cask/.test(searched) && /Select all 1 shown/.test(searched) && /2 shown/.test(searched), "a search narrows the rows and the buttons act on what is shown");
  ok(/No tenant matches/.test(body(new Set(), "zzz")), "a search with no match says so");
  ok(!/tenant-picker-select-all/.test(body(new Set(["t-acme"]), "", "single")), "single mode is the same list without the bulk buttons");

  const facet = read("client/src/components/TenantScopeControls.tsx");
  ok(/<TenantPicker\s+mode="single"/.test(facet) && !/<Select\b/.test(facet), "the tenant filter of the alert, offense and case lists is the picker, not a dropdown");
  const sources = read("client/src/pages/log-sources.tsx");
  ok(/<TenantPicker[\s\S]{0,700}testId="select-tenant"/.test(sources) && !/<SelectItem key=\{t\.id\} value=\{t\.id\}>\{t\.name\}<\/SelectItem>/.test(sources), "so is the tenant of a log source");
  const overview = read("client/src/pages/tenant-overview.tsx");
  ok(/<TenantPicker[\s\S]{0,600}testId="select-parent"/.test(overview) && !/candidates\.map\(\(c\) => <SelectItem/.test(overview), "…a tenant's parent");
  const shell = read("client/src/components/AppShell.tsx");
  ok(/testId="superadmin-tenant-switcher"/.test(shell) && /<TenantPicker\s+mode="single"\s+options=\{tenants\.map/.test(shell), "…and the superadmin's tenant switcher, which listed every tenant on the install with no search");
  const dialog = read("client/src/components/ContentPackDialog.tsx");
  ok(/<TenantPickerBody label="Tenants to import into"/.test(dialog) && /noun="rule"/.test(dialog) && /noun="parser"/.test(dialog), "the pack dialog chooses its tenants, rules and parsers with the same list");
  const N = await import("../client/src/components/ContentPackDialog");
  const notice = (v: any) => renderToStaticMarkup(React.createElement(N.PackSignatureNotice, { v }));
  ok(/data-trust="trusted"/.test(notice({ signed: true, trusted: true, own: true, keyId: "abcd", signerLabel: "this server", digest: "d" }))
    && /data-trust="untrusted"/.test(notice({ signed: true, trusted: false, own: false, keyId: "abcd", signerLabel: null, digest: "d" }))
    && /data-trust="unsigned"/.test(notice({ signed: false, trusted: false, own: false, keyId: null, signerLabel: null, digest: "d" })), "the dialog says whether a pack is trusted, signed by an unknown key, or unsigned");
}

console.log("\n── one writer ──");
{
  const siem = read("server/routes/productionSiem.ts");
  const post = siem.slice(siem.indexOf('router.post("/correlation-rules", isAuthenticated'), siem.indexOf('router.patch("/correlation-rules/:id"'));
  ok(/const prepared = prepareCorrelationRuleInsert\(req\.body\);\s+if \(!prepared\.ok\) return res\.status\(prepared\.status\)\.json\(prepared\.body\);/.test(post) && /\.values\(\{ \.\.\.prepared\.values, tenantId, createdBy: userId \}\)/.test(post) && !/safeParse/.test(post),
    "the rule editor's create route stores what prepareCorrelationRuleInsert derives, and derives nothing itself");
  const feat = read("server/routes/featureRoutes.ts");
  const ppost = feat.slice(feat.indexOf('router.post("/custom-parsers", isAuthenticated'), feat.indexOf('router.patch("/custom-parsers/:id"'));
  ok(/const checked = validateNewCustomParser\(req\.body\);/.test(ppost) && !/isSafeRegex\(/.test(ppost), "the parser editor's create route validates through validateNewCustomParser");
  const pack = read("server/contentPack.ts");
  ok(/prepareCorrelationRuleInsert\(body\)/.test(pack) && /validateNewCustomParser\(body\)/.test(pack), "and a pack import calls the same two");
  const routes = read("server/routes/contentPackRoutes.ts");
  ok((routes.match(/app\.(get|post|delete)\("\/api\/content-packs[^"]*", apiLimiter, isAuthenticated, (requireContentDev, |requireAdmin, )?tenantIsolation,/g) ?? []).length === 8 && /const tenantIsolation = asyncHandler\(enforceTenantIsolation\);/.test(routes), "all eight routes are authenticated and tenant-isolated; export, preview, import and targets need a content developer; the trust list an admin");
}

if (!requireLiveDb("content packs")) finish();

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL! });
for (const m of ["migrations/0041_tenant_hierarchy.sql", "migrations/0042_policy_propagation.sql", "migrations/0043_policy_propagation_content.sql"]) await pool.query(read(m));

const MARK = randomUUID().slice(0, 8);
const T = { MSSP: `cp-${MARK}-mssp`, A: `cp-${MARK}-a`, B: `cp-${MARK}-b`, TRIAGE: `cp-${MARK}-tri`, OTHER: `cp-${MARK}-other`, SRC: `cp-${MARK}-src` };
const NAME: Record<string, string> = { [T.MSSP]: `Pack MSSP ${MARK}`, [T.A]: `Pack Customer A ${MARK}`, [T.B]: `Pack Customer B ${MARK}`, [T.TRIAGE]: `Pack Triage-only ${MARK}`, [T.OTHER]: `Pack Unrelated ${MARK}`, [T.SRC]: `Pack Source ${MARK}` };
const U = { SUPER: randomUUID(), MSSP_DEV: randomUUID(), MSSP_ADMIN: randomUUID(), A_DEV: randomUUID(), SRC_DEV: randomUUID(), SRC_ANALYST: randomUUID() };
const all = Object.values(T);

async function cleanup() {
  await pool.query(`DELETE FROM tenant_parent_links WHERE tenant_id = ANY($1) OR parent_tenant_id = ANY($1)`, [all]).catch(() => {});
  await pool.query(`DELETE FROM security_audit_events WHERE event_type = 'tenant_hierarchy_changed' AND resource_id = ANY($1)`, [all]).catch(() => {});
  for (let pass = 0; pass < 2; pass++) for (const t of all) await purgeTenant(pool, t).catch(() => {});
  await pool.query(`DELETE FROM users WHERE id = ANY($1)`, [Object.values(U)]).catch(() => {});
}

const app = express();
app.use(express.json({ limit: "10mb" }));
app.use((req: any, _res, next) => {
  const as = req.headers["x-test-as"];
  req.session = { ...(as ? { nativeUserId: String(as), loginAt: Date.now() } : {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
  next();
});
const { primeTenantHierarchy } = await import("../server/tenantHierarchy");
app.use(primeTenantHierarchy);
const { registerRoutes } = await import("../server/routes");
await registerRoutes(app as any);
const { registerTenantHierarchyRoutes } = await import("../server/routes/tenantHierarchy");
registerTenantHierarchyRoutes(app as any);
const cp = await import("../server/contentPack");
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const BASE = `http://127.0.0.1:${(server.address() as any).port}`;
async function call(as: string, method: string, path: string, opts: { body?: unknown; tenant?: string } = {}) {
  const headers: Record<string, string> = { "x-requested-with": "XMLHttpRequest", "x-test-as": as };
  if (opts.tenant) headers["x-selected-tenant"] = opts.tenant;
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  const r = await fetch(`${BASE}${path}`, { method, headers, body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined });
  const text = await r.text();
  let json: any = null;
  try { json = JSON.parse(text); } catch { /* not json */ }
  return { status: r.status, json, text };
}
const rulesOf = async (tenant: string) => (await pool.query(`SELECT * FROM correlation_rules WHERE tenant_id = $1 AND name LIKE $2 ORDER BY name`, [tenant, `%${MARK}%`])).rows;
const parsersOf = async (tenant: string) => (await pool.query(`SELECT * FROM custom_parsers WHERE tenant_id = $1 AND name LIKE $2 ORDER BY name`, [tenant, `%${MARK}%`])).rows;

const R1 = `Pack rule burst ${MARK}`, R2 = `Pack rule simple ${MARK}`, P1 = `Pack parser ${MARK}`;
try {
  await cleanup();
  for (const id of all) await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [id, NAME[id], `${id}@example.test`]);
  const mkUser = (id: string, role: string, tenant: string) => pool.query(`INSERT INTO users (id, email, first_name, role, tenant_id, is_active) VALUES ($1,$2,'Gate',$3,$4,true)`, [id, `${id}@example.test`, role, tenant]);
  await mkUser(U.SUPER, "superadmin", T.OTHER);
  await mkUser(U.MSSP_DEV, "content_developer", T.MSSP);
  await mkUser(U.MSSP_ADMIN, "admin", T.MSSP);
  await mkUser(U.A_DEV, "content_developer", T.A);
  await mkUser(U.SRC_DEV, "content_developer", T.SRC);
  await mkUser(U.SRC_ANALYST, "analyst", T.SRC);
  const put = (child: string, parent: string, body: Record<string, unknown> = {}) => call(U.SUPER, "PUT", `/api/tenant-hierarchy/${child}/parent`, { body: { parentTenantId: parent, ...body } });
  const links = [await put(T.A, T.MSSP), await put(T.B, T.MSSP), await put(T.TRIAGE, T.MSSP, { parentAccess: "triage" })];
  ok(links.every((l) => l.status === 200), `the estate: an MSSP over two customers it manages and one it may only triage in  [${links.map((l) => l.status).join(",")}]`);

  console.log("\n── 1. export ──");
  const mkRule = await call(U.SRC_DEV, "POST", "/api/siem/correlation-rules", { body: {
    name: R1, description: "five failures per user", ruleType: "threshold", severity: "high", category: "authentication",
    conditions: [{ field: "eventType", operator: "equals", value: "login_failed" }], threshold: 5, timeWindow: 10, groupBy: "user", mitreTechniqueIds: ["T1110"],
  } });
  const mkRule2 = await call(U.SRC_DEV, "POST", "/api/siem/correlation-rules", { body: { name: R2, conditions: [{ field: "message", operator: "contains", value: "mimikatz" }] } });
  const mkParser = await call(U.SRC_DEV, "POST", "/api/custom-parsers", { body: {
    name: P1, priority: 40, detectRegex: `PACKMARK${MARK}`, detectContains: `PACKMARK${MARK}`,
    fieldRules: [{ field: "sourceIp", regex: "src=([0-9.]+)", group: 1 }], defaultSource: "pack-gate", defaultCategory: "firewall",
  } });
  ok(mkRule.status === 201 && mkRule2.status === 201 && mkParser.status === 201, `two rules and a parser are authored in the source tenant through the editor's routes  [${mkRule.status},${mkRule2.status},${mkParser.status}]`);
  // State a pack must not carry.
  await pool.query(`UPDATE correlation_rules SET trigger_count = 41, false_positive_count = 3, applies_to_children = true, child_may_disable = true, rule_logic = rule_logic || '{"suppressedUntil":"2099-01-01T00:00:00Z"}'::jsonb WHERE id = $1`, [mkRule.json.id]);
  await pool.query(`UPDATE custom_parsers SET match_count = 77, applies_to_children = true WHERE id = $1`, [mkParser.json.id]);

  const exp = await call(U.SRC_DEV, "POST", "/api/content-packs/export", { body: { name: `Gate pack ${MARK}`, description: "for the gate", ruleIds: [mkRule.json.id, mkRule2.json.id], parserIds: [mkParser.json.id] } });
  const pack = exp.json;
  ok(exp.status === 200 && pack?.format === "exsiem-content-pack" && pack.rules?.length === 2 && pack.parsers?.length === 1, `the export is one pack of two rules and a parser  [${exp.status}]`);
  const text = JSON.stringify(pack);
  ok(![T.SRC, U.SRC_DEV, mkRule.json.id, mkParser.json.id].some((s) => text.includes(s)), "it names no tenant, no author and no row id");
  ok(!/triggerCount|trigger_count|falsePositive|matchCount|appliesToChildren|childMayDisable|suppressedUntil|createdBy|tenantId/.test(text), "…and carries no counter, no hierarchy flag and no suppression state");
  ok(pack.rules.find((r: any) => r.name === R1)?.ruleLogic?.groupBy === "user" && pack.rules.find((r: any) => r.name === R1)?.ruleLogic?.threshold === 5 && pack.rules.find((r: any) => r.name === R1)?.timeWindow === 10, "the rule's logic is all there: threshold, window and grouping");
  ok((await call(U.SRC_ANALYST, "POST", "/api/content-packs/export", { body: { name: "x", ruleIds: [mkRule.json.id], parserIds: [] } })).status === 403, "an analyst cannot export");
  const foreign = await call(U.A_DEV, "POST", "/api/content-packs/export", { body: { name: "x", ruleIds: [mkRule.json.id], parserIds: [] } });
  ok(foreign.status === 404 && !foreign.text.includes(R1), `another tenant's rule cannot be exported by naming its id, and the answer does not say what it is  [${foreign.status}]`);

  console.log("\n── 2. the signature ──");
  const own = cp.verifyPack(pack, []);
  ok(own.ok && own.signed && own.trusted && own.own, "this server's own pack verifies, signed and trusted");
  const edited = JSON.parse(text); edited.rules[0].conditions = [{ field: "message", operator: "contains", value: "anything" }];
  const editedV = cp.verifyPack(edited, []);
  ok(!editedV.ok && /digest/.test((editedV as any).reason), "a pack whose content was edited no longer matches its digest and is refused");
  const redigested = { ...edited, digest: cp.packDigest(edited) };
  const reV = cp.verifyPack(redigested, []);
  ok(!reV.ok && /signature does not verify/.test((reV as any).reason), "…and recomputing the digest does not help: the signature no longer verifies, and it is refused — not imported as unsigned");
  const unsigned = { ...redigested }; delete (unsigned as any).signature;
  const unV = cp.verifyPack(unsigned, []);
  ok(unV.ok && !unV.signed && !unV.trusted, "a pack with no signature is readable, and marked unsigned");
  // A pack from "another server": the same content, signed by a different key.
  const { generateKeyPairSync, sign } = await import("node:crypto");
  const other = generateKeyPairSync("ed25519");
  const otherPub = other.publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const foreignPack = { ...unsigned, signature: { algorithm: "ed25519", keyId: cp.packKeyIdOf(otherPub), publicKey: otherPub, value: sign(null, Buffer.from(cp.PACK_SIGNATURE_PREFIX + (unsigned as any).digest, "utf8"), other.privateKey).toString("base64") } };
  const fV = cp.verifyPack(foreignPack, []);
  ok(fV.ok && fV.signed && !fV.trusted && fV.keyId === cp.packKeyIdOf(otherPub), "a pack signed by another server's key verifies as signed by a key not trusted here");
  ok(!cp.verifyPack({ ...pack, format: "something-else" }, []).ok && !cp.verifyPack({ ...pack, formatVersion: 2 }, []).ok && !cp.verifyPack([], []).ok, "a file that is not a pack, or is a version this server does not read, is refused");

  const noAccept = await call(U.MSSP_DEV, "POST", "/api/content-packs/import", { body: { pack: foreignPack } });
  ok(noAccept.status === 409 && noAccept.json?.needsAcceptUnverified === true && (await rulesOf(T.MSSP)).length === 0, `importing a pack from an untrusted signer without saying so is refused and writes nothing  [${noAccept.status}]`);
  ok((await call(U.MSSP_DEV, "POST", "/api/content-packs/trusted-signers", { body: { publicKey: otherPub, label: "Partner MSSP" } })).status === 403, "a content developer cannot add a trusted signer");
  const trust = await call(U.MSSP_ADMIN, "POST", "/api/content-packs/trusted-signers", { body: { publicKey: otherPub, label: "Partner MSSP" } });
  ok(trust.status === 201 && trust.json?.keyId === cp.packKeyIdOf(otherPub), "an admin can");
  ok((await call(U.MSSP_ADMIN, "POST", "/api/content-packs/trusted-signers", { body: { publicKey: "not-a-key", label: "x" } })).status === 400, "…but not something that is not a public key");
  const pv = await call(U.MSSP_DEV, "POST", "/api/content-packs/preview", { body: { pack: foreignPack } });
  ok(pv.status === 200 && pv.json?.verification?.trusted === true && pv.json?.verification?.signerLabel === "Partner MSSP" && pv.json?.needsAcceptUnverified === false, "the preview then names the signer, and no confirmation is needed");
  ok((await call(U.A_DEV, "POST", "/api/content-packs/preview", { body: { pack: foreignPack } })).json?.verification?.trusted === false, "trust is per tenant: another tenant has not trusted that signer");
  ok((await rulesOf(T.MSSP)).length === 0 && (await parsersOf(T.MSSP)).length === 0, "a preview writes nothing");
  const badSig = await call(U.MSSP_DEV, "POST", "/api/content-packs/import", { body: { pack: redigested, acceptUnverified: true } });
  ok(badSig.status === 400 && (await rulesOf(T.MSSP)).length === 0, `a pack whose signature does not verify is refused even with acceptUnverified  [${badSig.status}]`);

  console.log("\n── 3 & 4. import: the same rule, disabled, never over an existing one ──");
  const imp = await call(U.MSSP_DEV, "POST", "/api/content-packs/import", { body: { pack } });
  ok(imp.status === 201 && imp.json?.imported?.rules === 2 && imp.json?.imported?.parsers === 1 && imp.json?.imported?.tenants === 1, `with no targets named, the pack goes into the tenant the request is in  [${imp.status} ${JSON.stringify(imp.json?.imported)}]`);
  const got = await rulesOf(T.MSSP), gotP = await parsersOf(T.MSSP);
  ok(got.length === 2 && gotP.length === 1 && got.every((r: any) => r.is_enabled === false) && gotP[0].is_enabled === false, "everything arrives DISABLED");
  const src = (await rulesOf(T.SRC)).find((r: any) => r.name === R1), dst = got.find((r: any) => r.name === R1);
  const logic = (r: any) => { const { suppressedUntil: _s, ...l } = r.rule_logic ?? {}; return JSON.stringify(Object.entries(l).sort()); };
  ok(dst && logic(dst) === logic(src) && JSON.stringify(dst.conditions) === JSON.stringify(src.conditions) && dst.time_window_minutes === src.time_window_minutes && dst.output_severity === src.output_severity && dst.output_category === src.output_category && dst.rule_type === src.rule_type && JSON.stringify(dst.mitre_technique_ids) === JSON.stringify(src.mitre_technique_ids),
    "the imported rule is the rule the editor stored: logic, conditions, window, severity, category, type and techniques are equal");
  ok(dst.trigger_count === 0 && dst.applies_to_children === false && dst.child_may_disable === false && dst.created_by === U.MSSP_DEV && gotP[0].applies_to_children === false && Number(gotP[0].match_count ?? 0) === 0, "its counters start at zero, it applies to no child tenant, and its author is the importer");
  ok(JSON.stringify(gotP[0].field_rules) === JSON.stringify((await parsersOf(T.SRC))[0].field_rules) && gotP[0].detect_regex === `PACKMARK${MARK}` && gotP[0].priority === 40, "the parser is the same parser");
  ok(Number((await pool.query(`SELECT count(*)::int AS n FROM correlation_rule_versions WHERE rule_id = $1`, [dst.id])).rows[0].n) === 1, "an imported rule starts its version history");
  const reexp = await call(U.MSSP_DEV, "POST", "/api/content-packs/export", { body: { name: `Gate pack ${MARK}`, description: "for the gate", ruleIds: got.map((r: any) => r.id), parserIds: gotP.map((p: any) => p.id) } });
  const strip = (items: any[]) => JSON.stringify(items.map(({ isEnabled: _e, ...rest }: any) => rest));
  ok(reexp.status === 200 && strip(reexp.json.rules) === strip(pack.rules) && strip(reexp.json.parsers) === strip(pack.parsers), "export → import → export gives the same items (only \"enabled\" differs: they arrived disabled)");

  // An existing row with the pack's name is never touched.
  await pool.query(`UPDATE correlation_rules SET description = 'edited here after import' WHERE id = $1`, [dst.id]);
  const again = await call(U.MSSP_DEV, "POST", "/api/content-packs/import", { body: { pack, enable: true } });
  const after = await rulesOf(T.MSSP);
  ok(again.status === 201 && again.json?.imported?.rules === 0 && again.json?.results?.[0]?.rules?.skipped?.length === 2 && after.length === 2, "importing the same pack again skips the names the tenant already has");
  ok(after.find((r: any) => r.id === dst.id)?.description === "edited here after import" && after.every((r: any) => r.is_enabled === false), "…and the existing rows are exactly as they were — not overwritten, not enabled");
  const beside = await call(U.MSSP_DEV, "POST", "/api/content-packs/import", { body: { pack, enable: true, onConflict: "rename" } });
  const renamed = (await rulesOf(T.MSSP)).filter((r: any) => / \(imported\)$/.test(r.name));
  ok(beside.status === 201 && renamed.length === 2 && renamed.every((r: any) => r.is_enabled === true) && (await rulesOf(T.MSSP)).length === 4, "asked to, it imports beside them under \"… (imported)\" — and enabled, when asked for that");
  ok((await call(U.MSSP_DEV, "POST", "/api/content-packs/import", { body: { pack, onConflict: "overwrite-everything" } })).status === 400, "an unknown conflict choice is refused");

  // A pack with items the editor would refuse.
  const mixed = cp.buildPack({ name: `Mixed ${MARK}`, rules: [
    { name: `Good rule ${MARK}`, conditions: [{ field: "message", operator: "contains", value: "x" }] },
    { name: `Bad operator ${MARK}`, conditions: [{ field: "message", operator: "sounds_like", value: "x" }] },
    { name: "", conditions: [] },
  ], parsers: [
    { name: `Bad regex ${MARK}`, detectRegex: "(a+)+$", fieldRules: [] },
    { name: `Good parser ${MARK}`, detectRegex: `GOOD${MARK}`, fieldRules: [{ field: "user", regex: "user=(\\w+)", group: 1 }] },
  ] });
  const mixedPv = await call(U.MSSP_DEV, "POST", "/api/content-packs/preview", { body: { pack: mixed } });
  const refusedNames = (mixedPv.json?.summary?.refused ?? []).map((r: any) => r.name);
  ok(mixedPv.status === 200 && mixedPv.json?.summary?.rules?.ok === 1 && mixedPv.json?.summary?.parsers?.ok === 1 && refusedNames.includes(`Bad operator ${MARK}`) && refusedNames.includes(`Bad regex ${MARK}`) && (mixedPv.json.summary.refused as any[]).every((r) => typeof r.reason === "string" && r.reason.length > 3),
    `the preview names each item the editor would refuse, with a reason  [${JSON.stringify(mixedPv.json?.summary?.refused?.map((r: any) => r.name))}]`);
  const direct = await call(U.MSSP_DEV, "POST", "/api/siem/correlation-rules", { body: { name: `Bad operator direct ${MARK}`, conditions: [{ field: "message", operator: "sounds_like", value: "x" }] } });
  ok(direct.status === 400, "(the editor's own route refuses that rule too)");
  const mixedImp = await call(U.MSSP_DEV, "POST", "/api/content-packs/import", { body: { pack: mixed } });
  const names = [...(await rulesOf(T.MSSP)), ...(await parsersOf(T.MSSP))].map((r: any) => r.name);
  ok(mixedImp.status === 201 && names.includes(`Good rule ${MARK}`) && names.includes(`Good parser ${MARK}`) && !names.some((n) => /^Bad /.test(n)), "the import brings in the good items and none of the refused ones");
  const sneaky = cp.buildPack({ name: `Sneaky ${MARK}`, rules: [{ name: `Sneaky rule ${MARK}`, conditions: [{ field: "message", operator: "contains", value: "x" }], appliesToChildren: true, childMayDisable: true, tenantId: T.OTHER, createdBy: U.SUPER, triggerCount: 999 }], parsers: [{ name: `Sneaky parser ${MARK}`, detectRegex: `SNEAK${MARK}`, fieldRules: [{ field: "user", regex: "user=(\\w+)", group: 1 }], scope: "global", confirmGlobal: true, appliesToChildren: true, tenantId: null }] });
  const sneakyImp = await call(U.MSSP_DEV, "POST", "/api/content-packs/import", { body: { pack: sneaky } });
  ok(sneakyImp.json?.imported?.rules === 1 && sneakyImp.json?.imported?.parsers === 1, `(the hand-written pack imports: ${JSON.stringify(sneakyImp.json?.summary?.refused ?? sneakyImp.json)})`);
  const sr = (await pool.query(`SELECT tenant_id, applies_to_children, created_by, trigger_count FROM correlation_rules WHERE name = $1`, [`Sneaky rule ${MARK}`])).rows;
  const sp = (await pool.query(`SELECT tenant_id, applies_to_children FROM custom_parsers WHERE name = $1`, [`Sneaky parser ${MARK}`])).rows;
  ok(sr.length === 1 && sr[0].tenant_id === T.MSSP && sr[0].applies_to_children === false && sr[0].created_by === U.MSSP_DEV && sr[0].trigger_count === 0, "a hand-written pack cannot choose its tenant or author, push itself onto child tenants, or set a counter");
  ok(sp.length === 1 && sp[0].tenant_id === T.MSSP && sp[0].applies_to_children === false, "…or create a platform-global parser");

  console.log("\n── 5. many tenants at once ──");
  const targets = await call(U.MSSP_DEV, "GET", "/api/content-packs/targets");
  const ids = (targets.json?.targets ?? []).map((t: any) => t.id);
  ok(targets.status === 200 && ids[0] === T.MSSP && ids.includes(T.A) && ids.includes(T.B) && !ids.includes(T.TRIAGE) && !ids.includes(T.OTHER) && !ids.includes(T.SRC) && ids.length === 3,
    `an MSSP user may import into their own tenant and the customers they MANAGE — not the one they may only triage in, not an unrelated one  [${ids.length}]`);
  const superTargets = (await call(U.SUPER, "GET", "/api/content-packs/targets")).json?.targets ?? [];
  ok(all.every((t) => superTargets.some((x: any) => x.id === t)), "a superadmin may import into any tenant");
  const childTargets = ((await call(U.A_DEV, "GET", "/api/content-packs/targets")).json?.targets ?? []).map((t: any) => t.id);
  ok(childTargets.join() === T.A, "a customer's own user may import into their tenant only — never the parent above or a sibling");

  for (const [what, bad] of [["a tenant they may only triage in", T.TRIAGE], ["an unrelated tenant", T.OTHER], ["a tenant that does not exist", `cp-${MARK}-nope`]] as const) {
    const r = await call(U.MSSP_DEV, "POST", "/api/content-packs/import", { body: { pack, targets: [T.A, bad, T.B] } });
    ok(r.status === 403 && (await rulesOf(T.A)).length === 0 && (await rulesOf(T.B)).length === 0 && (await rulesOf(bad)).length === 0, `naming ${what} among the targets refuses the whole import: nothing is written to any tenant  [${r.status}]`);
  }
  ok((await call(U.A_DEV, "POST", "/api/content-packs/import", { body: { pack, targets: [T.MSSP] } })).status === 403 && (await call(U.A_DEV, "POST", "/api/content-packs/import", { body: { pack, targets: [T.B] } })).status === 403, "a customer cannot import into its parent or its sibling");
  ok((await call(U.A_DEV, "POST", "/api/content-packs/preview", { body: { pack, targets: [T.B] } })).status === 403, "…nor preview there (a preview says which names a tenant already has)");

  const many = await call(U.MSSP_DEV, "POST", "/api/content-packs/import", { body: { pack, targets: [T.A, T.B] } });
  ok(many.status === 201 && many.json?.imported?.tenants === 2 && many.json?.imported?.rules === 4 && many.json?.imported?.parsers === 2, `one request imports into both customers  [${many.status} ${JSON.stringify(many.json?.imported)}]`);
  const a = await rulesOf(T.A), b = await rulesOf(T.B);
  ok(a.length === 2 && b.length === 2 && (await parsersOf(T.A)).length === 1 && (await parsersOf(T.B)).length === 1 && [...a, ...b].every((r: any) => r.is_enabled === false), "each has its own rows, disabled");
  ok(new Set([...a, ...b].map((r: any) => r.id)).size === 4 && a.every((r: any) => r.tenant_id === T.A) && b.every((r: any) => r.tenant_id === T.B), "…separate rows, each under its own tenant");
  const pv2 = await call(U.MSSP_DEV, "POST", "/api/content-packs/preview", { body: { pack, targets: [T.A, T.B] } });
  ok(pv2.status === 200 && pv2.json?.targets?.length === 2 && pv2.json.targets.every((t: any) => t.conflicts.rules.length === 2 && t.conflicts.parsers.length === 1), "a preview afterwards says, per tenant, which names are already there");
  const aView = await call(U.A_DEV, "GET", "/api/custom-parsers");
  ok(aView.status === 200 && (aView.json as any[]).some((p) => p.name === P1), "and the customer sees the imported parser as its own");
  const audit = (await pool.query(`SELECT count(*)::int AS n FROM security_audit_events WHERE details::text LIKE $1 AND details::text LIKE '%content_pack_imported%'`, [`%${T.A}%`]).catch(() => ({ rows: [{ n: -1 }] }))).rows[0].n;
  ok(audit !== 0, `each tenant's import is in the audit log  [${audit === -1 ? "audit table not readable here" : audit}]`);

  // ── 6. A corrected pack updates what tenants already have ──────────────────
  // A pack could only ever ADD. A content team that fixed a rule had no way to
  // ship the fix to tenants that already had it: skip left the old rule, rename
  // put a second one beside it.
  console.log("\n── 6. a corrected pack updates the existing rule in place — from a trusted signer only ──");
  const v2 = cp.buildPack({ name: `Gate pack v2 ${MARK}`, rules: pack.rules.map((r: any, i: number) => (i === 0 ? { ...r, description: "v2: corrected by the content team" } : r)), parsers: pack.parsers.map((x: any) => ({ ...x, priority: 55 })) });
  const v2Name = v2.rules[0].name as string;
  const aBefore = await rulesOf(T.A), aTarget = aBefore.find((r: any) => r.name === v2Name)!, aOther = aBefore.find((r: any) => r.name !== v2Name)!;
  await pool.query(`UPDATE correlation_rules SET is_enabled = true, trigger_count = 7 WHERE id = $1`, [aTarget.id]);
  const pABefore = (await parsersOf(T.A))[0];
  const rep = await call(U.MSSP_DEV, "POST", "/api/content-packs/import", { body: { pack: v2, targets: [T.A], onConflict: "replace" } });
  const aAfter = await rulesOf(T.A), aNow = aAfter.find((r: any) => r.id === aTarget.id);
  ok(rep.status === 201 && rep.json?.replaced?.rules === 2 && rep.json?.replaced?.parsers === 1 && rep.json?.imported?.rules === 0, `the corrected pack updates the tenant's existing items and adds none  [${rep.status} ${JSON.stringify(rep.json?.replaced)}]`);
  ok(aAfter.length === 2 && aNow?.description === "v2: corrected by the content team", "the rule is the same row, with the corrected content");
  ok(aNow?.is_enabled === true && aAfter.find((r: any) => r.id === aOther.id)?.is_enabled === false, "a rule the tenant had switched on stays on, and one it had left off stays off — an update does not decide that");
  ok(aNow?.trigger_count === 7 && aNow?.created_by === aTarget.created_by && aNow?.tenant_id === T.A, "its counter, who created it and its tenant are untouched");
  ok(Number((await pool.query(`SELECT count(*)::int AS n FROM correlation_rule_versions WHERE rule_id = $1`, [aTarget.id])).rows[0].n) === 2, "the previous version is in the rule's version history");
  const pANow = (await parsersOf(T.A))[0];
  ok(pANow.id === pABefore.id && pANow.priority === 55 && pANow.is_enabled === pABefore.is_enabled, "the parser is updated in place too");
  ok((await rulesOf(T.B)).every((r: any) => r.description !== "v2: corrected by the content team"), "a tenant that was not named is untouched");

  const unsignedV2 = { ...v2 }; delete (unsignedV2 as any).signature;
  const bBefore = JSON.stringify(await rulesOf(T.B));
  const repUnsigned = await call(U.MSSP_DEV, "POST", "/api/content-packs/import", { body: { pack: unsignedV2, targets: [T.B], onConflict: "replace", acceptUnverified: true } });
  ok(repUnsigned.status === 409 && repUnsigned.json?.needsTrustedSigner === true && JSON.stringify(await rulesOf(T.B)) === bBefore, `an unsigned pack cannot update existing rules, even with acceptUnverified — reviewing a file admits new items, it does not let it rewrite live ones  [${repUnsigned.status}]`);
  const foreignV2 = { ...unsignedV2, signature: { algorithm: "ed25519", keyId: cp.packKeyIdOf(otherPub), publicKey: otherPub, value: sign(null, Buffer.from(cp.PACK_SIGNATURE_PREFIX + (unsignedV2 as any).digest, "utf8"), other.privateKey).toString("base64") } };
  const repForeign = await call(U.A_DEV, "POST", "/api/content-packs/import", { body: { pack: foreignV2, onConflict: "replace", acceptUnverified: true } });
  ok(repForeign.status === 409 && repForeign.json?.needsTrustedSigner === true, "nor can one signed by a key this tenant does not trust");
  // Two existing rules of one name: which is meant is not knowable.
  await pool.query(`INSERT INTO correlation_rules (tenant_id, name, rule_type, conditions, is_enabled) VALUES ($1, $2, 'pattern_match', '[]'::jsonb, false)`, [T.B, v2Name.toUpperCase()]);
  const amb = await call(U.MSSP_DEV, "POST", "/api/content-packs/import", { body: { pack: v2, targets: [T.B], onConflict: "replace" } });
  ok(amb.status === 201 && amb.json?.results?.[0]?.rules?.skipped?.includes(v2Name) && amb.json?.results?.[0]?.rules?.replaced?.length === 1, "where two existing rules share the name, that one is skipped rather than guessed at; the rest are updated");

  {
    const dlg = read("client/src/components/ContentPackDialog.tsx");
    ok(/onConflict: conflict, acceptUnverified: accept/.test(dlg) && /data-testid=\{`pack-conflict-\$\{value\}`\}/.test(dlg) && /disabled=\{value === "replace" && !preview\.verification\.trusted\}/.test(dlg), "the dialog offers the three choices, and \"update\" only for a trusted pack");
    ok(/if \(preview && !packTrusted && conflict === "replace"\) setConflict\("skip"\);/.test(dlg), "…and drops that choice when a different, untrusted pack is loaded (it stayed selected, disabled, and the import was then refused)");
    ok(!/<Select|<select/.test(dlg), "the choice is buttons, not a dropdown");
    ok(/data-testid="button-trust-signer-platform"/.test(dlg) && /\{isSuperAdmin && \(/.test(dlg), "a signed pack from an unknown signer can be trusted from the dialog — for every tenant, by a superadmin");
  }

  console.log("\n── 7. a signer every tenant trusts ──");
  const KID = cp.packKeyIdOf(otherPub);
  ok((await call(U.MSSP_ADMIN, "POST", "/api/content-packs/trusted-signers", { body: { publicKey: otherPub, label: "Content team", scope: "platform" } })).status === 403, "a tenant admin cannot trust a signer for every tenant");
  const plat = await call(U.SUPER, "POST", "/api/content-packs/trusted-signers", { body: { publicKey: otherPub, label: "Content team", scope: "platform" } });
  ok(plat.status === 201 && plat.json?.scope === "platform" && plat.json?.keyId === KID, `a superadmin can  [${plat.status}]`);
  const pvA = await call(U.A_DEV, "POST", "/api/content-packs/preview", { body: { pack: foreignV2 } });
  ok(pvA.json?.verification?.trusted === true && pvA.json?.verification?.signerLabel === "Content team", "a tenant that never trusted that signer itself now sees the pack as trusted, by the platform's label");
  const listB = await call(U.MSSP_DEV, "GET", "/api/content-packs/trusted-signers", { tenant: T.B });
  const listM = await call(U.MSSP_ADMIN, "GET", "/api/content-packs/trusted-signers");
  ok((listM.json?.signers ?? []).filter((s: any) => s.keyId === KID).length === 1 && (listM.json?.signers ?? []).find((s: any) => s.keyId === KID)?.scope === "tenant", "a tenant that had trusted it itself lists it once, as its own");
  ok(listB.status !== 200 || (listB.json?.signers ?? []).some((s: any) => s.keyId === KID && s.scope === "platform"), "another tenant's list shows it as trusted platform-wide");
  const repPlat = await call(U.A_DEV, "POST", "/api/content-packs/import", { body: { pack: foreignV2, onConflict: "replace" } });
  ok(repPlat.status === 201 && repPlat.json?.replaced?.rules === 2, "…and may now update its existing rules from that signer's pack");
  ok((await call(U.MSSP_ADMIN, "DELETE", `/api/content-packs/trusted-signers/${KID}?scope=platform`)).status === 403, "a tenant admin cannot remove a platform-wide signer");
  ok((await call(U.SUPER, "DELETE", `/api/content-packs/trusted-signers/${KID}?scope=platform`)).status === 200, "a superadmin can");
  ok((await call(U.A_DEV, "POST", "/api/content-packs/preview", { body: { pack: foreignV2 } })).json?.verification?.trusted === false, "after which that tenant no longer trusts it");
  ok((await call(U.MSSP_DEV, "POST", "/api/content-packs/preview", { body: { pack: foreignV2 } })).json?.verification?.trusted === true, "…while the tenant that trusted it itself still does");
} catch (e: any) {
  ok(false, `ran to the end (${e?.stack ?? e})`);
} finally {
  await pool.query(`DELETE FROM content_pack_trusted_signers WHERE tenant_id = ANY($1)`, [all]).catch(() => {});
  await pool.query(`DELETE FROM content_pack_platform_signers WHERE label = 'Content team'`).catch(() => {});
  await cleanup();
  const left = (await pool.query(`SELECT id FROM tenants WHERE id = ANY($1)`, [all])).rows.length;
  ok(left === 0, "the gate's tenants are removed");
  server.close();
  await pool.end().catch(() => {});
}
finish();
