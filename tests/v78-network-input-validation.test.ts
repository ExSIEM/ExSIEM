/**
 * Gate for EXPANDED-V78-002 / -003 / -004 — the three "documented as an IP, typed
 * as text" input-integrity defects found in the v78 expanded validation.
 *
 * All three had the same shape. A column the UI labels "Device IP address or CIDR",
 * or a field whose form offers a fixed select, is a plain `text` column;
 * `createInsertSchema()` faithfully reproduces "any string"; and so on v78 (2.1185.0)
 * every one of these returned 2xx and persisted the value:
 *
 *   POST  /api/network-assets    {"name":"", "ipAddress":"not-an-ip", "criticality":"<arbitrary>"}
 *   PATCH /api/network-assets/:id  same, over a previously VALID asset
 *   POST  /api/network-segments  {"name":"", "cidr":"not-a-cidr"}
 *   PATCH /api/network-segments/:id  same, over a previously VALID segment
 *   POST  /api/siem/log-sources  {"sourceIp":"not-an-ip"}   → 201
 *   PATCH /api/siem/log-sources/:id {"sourceIp":"still-not-an-ip"} → 200
 *
 * This gate is BEHAVIOURAL where it matters: sections A-D execute the real, shipped
 * zod objects that those six routes parse with, on the report's literal inputs. If a
 * refinement is dropped, weakened, or reordered out of effect, the schema accepts the
 * garbage again and these assertions go red — no source text is matched to decide it.
 *
 * Section E is the one STRUCTURAL part, and is labelled as such: it walks the TS AST
 * of the four routes.ts/productionSiem.ts handlers to prove each one actually feeds
 * its request body to the strict schema and returns 400 before touching storage. A
 * correct schema wired to nothing protects nobody, and executing those handlers for
 * real needs an authenticated session against a live database, which this gate does
 * not have.
 *
 * Run:  npx tsx tests/v78-network-input-validation.test.ts
 */
import { randomBytes } from "crypto";
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");

import { readFileSync } from "fs";
import { routeSourceFiles } from "./_route-source";
import { dirname, resolve } from "path";
import { fileURLToPath } from "url";
import net from "net";
import ts from "typescript";

import { isIPv4, isIPv6, isCidr, isIpOrCidr } from "../shared/netAddress";
import {
  insertNetworkAssetSchema, patchNetworkAssetSchema,
  insertNetworkSegmentSchema, patchNetworkSegmentSchema,
  NETWORK_ASSET_TYPES,
} from "../shared/schema";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else { failed++; failures.push(label); console.log(`  ✗ ${label}`); }
}

/** A valid asset body, so a rejection can only be attributed to the field under test. */
const VALID_ASSET = {
  name: "web01",
  assetType: "server",
  ipAddress: "10.0.0.10",
  criticality: "high",
  status: "active",
  tenantId: "t-1",
};
/** A valid segment body, likewise. */
const VALID_SEGMENT = {
  name: "Production Network",
  networkRange: "192.168.1.0/24",
  segmentType: "production",
  securityZone: "trusted",
  tenantId: "t-1",
};

function main() {
  console.log("\n══ v78 network-input validation gate ══");

  // ── A. Address grammar ────────────────────────────────────────────────────
  // The grammar underpins all three fixes, so it is checked against an independent
  // oracle (Node's own net.isIP) rather than against my expectations of it.
  console.log("\n── A. shared/netAddress grammar vs net.isIP ──");
  {
    const corpus = [
      "10.0.0.1", "0.0.0.0", "255.255.255.255", "192.168.1.10",
      "010.1.1.1", "1.2.3", "1.2.3.4.5", "256.1.1.1", "", " ", "1.2.3.4 ",
      "not-an-ip", "still-not-an-ip", "localhost", "example.com", "not-a-cidr",
      "::1", "::", "2001:db8::1", "fe80::1", "::ffff:192.168.1.1",
      "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8",
      "1:2:3:4:5:6:7:8:9", "1::2::3", ":::", "1:::2", ":1::", "12345::1",
      "gggg::1", "1:2:3:4:5:6:1.2.3.4", "1.2.3.4::", "::1.2.3.4",
      ":1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8:", "2001:db8::1::2",
    ];
    let mismatches: string[] = [];
    for (const c of corpus) {
      const mine = isIPv4(c) ? 4 : isIPv6(c) ? 6 : 0;
      if (mine !== net.isIP(c)) mismatches.push(`${JSON.stringify(c)} mine=${mine} node=${net.isIP(c)}`);
    }
    ok(mismatches.length === 0, `address grammar agrees with net.isIP on all ${corpus.length} cases${mismatches.length ? " — " + mismatches.join(", ") : ""}`);
    // The ONE deliberate divergence, asserted so it stays deliberate: a zone index
    // names a local interface and is meaningless as a stored device identity.
    ok(net.isIP("fe80::1%eth0") === 6 && !isIPv6("fe80::1%eth0"), "IPv6 zone index is deliberately rejected (net.isIP accepts it)");

    for (const [v, want] of [
      ["10.0.0.0/24", true], ["0.0.0.0/0", true], ["10.0.0.5/32", true],
      ["2001:db8::/32", true], ["::/0", true], ["fe80::1/128", true],
      ["10.0.0.0/33", false], ["2001:db8::/129", false], ["10.0.0.0/", false],
      ["/24", false], ["10.0.0.0", false], ["10.0.0.0/024", false],
      ["10.0.0.0/+4", false], ["10.0.0.0/-1", false], ["300.0.0.0/24", false],
      ["10.0.0.0/24/8", false], ["not-a-cidr", false],
    ] as [string, boolean][]) {
      ok(isCidr(v) === want, `isCidr(${JSON.stringify(v)}) === ${want}`);
    }
    ok(isIpOrCidr("10.0.0.5") && isIpOrCidr("2001:db8::1") && isIpOrCidr("10.0.0.0/24") && isIpOrCidr("2001:db8::/32"),
       "isIpOrCidr accepts IPv4, IPv6, IPv4 CIDR and IPv6 CIDR");
  }

  // ── B. Network asset (EXPANDED-V78-002) ───────────────────────────────────
  console.log("\n── B. network asset create/patch (EXPANDED-V78-002) ──");
  {
    ok(insertNetworkAssetSchema.safeParse(VALID_ASSET).success, "control: a valid asset still parses");

    // The report's literal create body.
    const reported = insertNetworkAssetSchema.safeParse({
      ...VALID_ASSET, name: "", ipAddress: "not-an-ip", criticality: "totally-made-up",
    });
    ok(!reported.success, "the reported create body (blank name + not-an-ip + arbitrary criticality) is REJECTED");

    for (const bad of ["", "   ", "\t\n"]) {
      ok(!insertNetworkAssetSchema.safeParse({ ...VALID_ASSET, name: bad }).success, `blank name ${JSON.stringify(bad)} rejected`);
    }
    for (const bad of ["not-an-ip", "still-not-an-ip", "example.com", "10.0.0", "999.1.1.1", "10.0.0.0/33", "gggg::1"]) {
      ok(!insertNetworkAssetSchema.safeParse({ ...VALID_ASSET, ipAddress: bad }).success, `malformed ipAddress ${JSON.stringify(bad)} rejected`);
    }
    for (const good of ["10.0.0.10", "2001:db8::1", "10.0.0.0/24", "2001:db8::/32"]) {
      const r = insertNetworkAssetSchema.safeParse({ ...VALID_ASSET, ipAddress: good });
      ok(r.success && (r.data as any).ipAddress === good, `valid ipAddress ${good} accepted and read back unchanged`);
    }
    // Optional means optional: omitted, blank and null all stay acceptable, because
    // the forms bind "" for an untouched input and the CSV cells pass "" through.
    for (const [label, body] of [
      ["omitted", { ...VALID_ASSET, ipAddress: undefined }],
      ["blank string", { ...VALID_ASSET, ipAddress: "" }],
      ["null", { ...VALID_ASSET, ipAddress: null }],
    ] as [string, any][]) {
      ok(insertNetworkAssetSchema.safeParse(body).success, `no-IP asset (${label}) still accepted`);
    }

    for (const bad of ["laptop", "toaster", "SERVERS", ""]) {
      ok(!insertNetworkAssetSchema.safeParse({ ...VALID_ASSET, assetType: bad }).success, `unsupported assetType ${JSON.stringify(bad)} rejected`);
    }
    for (const bad of ["totally-made-up", "urgent", "P0"]) {
      ok(!insertNetworkAssetSchema.safeParse({ ...VALID_ASSET, criticality: bad }).success, `unsupported criticality ${JSON.stringify(bad)} rejected`);
    }
    for (const bad of ["online", "offline", "retired"]) {
      ok(!insertNetworkAssetSchema.safeParse({ ...VALID_ASSET, status: bad }).success, `unsupported status ${JSON.stringify(bad)} rejected`);
    }

    // The vocabulary must still contain every value ExSIEM's OWN writers produce.
    // Closing the enum to the ten UI select options would reject the platform's own
    // rows: discovery writes "unknown", the seeders write "domain_controller", and
    // agent registration writes "endpoint".
    for (const own of ["unknown", "domain_controller", "endpoint"]) {
      ok(NETWORK_ASSET_TYPES.includes(own as any) && insertNetworkAssetSchema.safeParse({ ...VALID_ASSET, assetType: own }).success,
         `ExSIEM's own asset type "${own}" is still accepted`);
    }
    // Case/separator folding, so closing the enum does not turn working CSV imports
    // into row errors over letter case alone.
    for (const [input, want] of [["Server", "server"], ["Domain Controller", "domain_controller"], ["domain-controller", "domain_controller"], ["  FIREWALL  ", "firewall"]] as [string, string][]) {
      const r = insertNetworkAssetSchema.safeParse({ ...VALID_ASSET, assetType: input });
      ok(r.success && (r.data as any).assetType === want, `assetType ${JSON.stringify(input)} normalises to ${want}`);
    }

    // PATCH: the report's second half — corrupting a previously VALID asset.
    ok(!patchNetworkAssetSchema.safeParse({ name: "" }).success, "PATCH blank name rejected");
    ok(!patchNetworkAssetSchema.safeParse({ ipAddress: "not-an-ip" }).success, "PATCH malformed ipAddress rejected");
    ok(!patchNetworkAssetSchema.safeParse({ assetType: "laptop" }).success, "PATCH unsupported assetType rejected");
    ok(!patchNetworkAssetSchema.safeParse({ criticality: "totally-made-up" }).success, "PATCH unsupported criticality rejected");
    ok(!patchNetworkAssetSchema.safeParse({ status: "online" }).success, "PATCH unsupported status rejected");
    ok(patchNetworkAssetSchema.safeParse({ criticality: "low" }).success, "PATCH a single valid field still accepted");
    // Strict: unknown keys are a 400, not a silent drop, and tenantId is not
    // client-settable — ownership stays server-assigned.
    ok(!patchNetworkAssetSchema.safeParse({ name: "web01", nonsenseKey: 1 }).success, "PATCH unknown key rejected (.strict)");
    ok(!patchNetworkAssetSchema.safeParse({ tenantId: "someone-elses-tenant" }).success, "PATCH cannot set tenantId");
  }

  // ── C. Network segment (EXPANDED-V78-003) ─────────────────────────────────
  console.log("\n── C. network segment create/patch (EXPANDED-V78-003) ──");
  {
    ok(insertNetworkSegmentSchema.safeParse(VALID_SEGMENT).success, "control: a valid segment still parses");
    const reported = insertNetworkSegmentSchema.safeParse({ ...VALID_SEGMENT, name: "", networkRange: "not-a-cidr" });
    ok(!reported.success, "the reported create body (blank name + not-a-cidr) is REJECTED");

    for (const bad of ["", "   "]) {
      ok(!insertNetworkSegmentSchema.safeParse({ ...VALID_SEGMENT, name: bad }).success, `blank segment name ${JSON.stringify(bad)} rejected`);
    }
    for (const bad of ["not-a-cidr", "192.168.1.0", "2001:db8::1", "192.168.1.0/33", "2001:db8::/129", "192.168.1.0/", "192.168.1.0/abc"]) {
      ok(!insertNetworkSegmentSchema.safeParse({ ...VALID_SEGMENT, networkRange: bad }).success, `malformed networkRange ${JSON.stringify(bad)} rejected`);
    }
    for (const good of ["192.168.1.0/24", "10.0.0.0/8", "0.0.0.0/0", "2001:db8::/32", "::/0"]) {
      const r = insertNetworkSegmentSchema.safeParse({ ...VALID_SEGMENT, networkRange: good });
      ok(r.success && (r.data as any).networkRange === good, `valid CIDR ${good} accepted and read back unchanged`);
    }
    // The adjacent enum guard was already working; it must stay working (the report
    // was explicit that this is not a blanket failure of segment validation).
    ok(!insertNetworkSegmentSchema.safeParse({ ...VALID_SEGMENT, segmentType: "not-a-type" }).success, "unsupported segmentType still rejected");
    ok(!insertNetworkSegmentSchema.safeParse({ ...VALID_SEGMENT, securityZone: "not-a-zone" }).success, "unsupported securityZone still rejected");

    ok(!patchNetworkSegmentSchema.safeParse({ name: "" }).success, "PATCH blank segment name rejected");
    ok(!patchNetworkSegmentSchema.safeParse({ networkRange: "not-a-cidr" }).success, "PATCH malformed networkRange rejected");
    ok(patchNetworkSegmentSchema.safeParse({ networkRange: "10.1.0.0/16" }).success, "PATCH a valid CIDR still accepted");
    ok(!patchNetworkSegmentSchema.safeParse({ name: "ok", nonsenseKey: 1 }).success, "PATCH unknown key rejected (.strict)");
    ok(!patchNetworkSegmentSchema.safeParse({ tenantId: "someone-elses-tenant" }).success, "PATCH cannot set tenantId");
  }

  // ── D. Log source sourceIp (EXPANDED-V78-004) ─────────────────────────────
  console.log("\n── D. log source Device IP / CIDR (EXPANDED-V78-004) ──");
  return import("../server/routes/productionSiem").then(({ logSourceCreateSchema, logSourceUpdateSchema }) => {
    const VALID_SOURCE = { name: "test-source", sourceType: "webhook" as const };
    ok(logSourceCreateSchema.safeParse(VALID_SOURCE).success, "control: a valid source with no sourceIp parses");

    ok(!logSourceCreateSchema.safeParse({ ...VALID_SOURCE, sourceIp: "not-an-ip" }).success,
       'the reported create body (sourceIp "not-an-ip") is REJECTED');
    ok(!logSourceUpdateSchema.safeParse({ sourceIp: "still-not-an-ip" }).success,
       'the reported update body (sourceIp "still-not-an-ip") is REJECTED');

    for (const bad of ["not-an-ip", "still-not-an-ip", "syslog.example.com", "10.0.0", "10.0.0.0/33", "gggg::1"]) {
      ok(!logSourceCreateSchema.safeParse({ ...VALID_SOURCE, sourceIp: bad }).success, `malformed sourceIp ${JSON.stringify(bad)} rejected on create`);
      ok(!logSourceUpdateSchema.safeParse({ sourceIp: bad }).success, `malformed sourceIp ${JSON.stringify(bad)} rejected on update`);
    }
    for (const good of ["10.0.1.15", "2001:db8::1", "10.0.0.0/24", "2001:db8::/32"]) {
      const r = logSourceCreateSchema.safeParse({ ...VALID_SOURCE, sourceIp: good });
      ok(r.success && (r.data as any).sourceIp === good, `valid sourceIp ${good} accepted and read back unchanged`);
      ok(logSourceUpdateSchema.safeParse({ sourceIp: good }).success, `valid sourceIp ${good} accepted on update`);
    }
    // Optional stays optional — the form binds "" for an untouched input.
    for (const [label, v] of [["omitted", undefined], ["blank", ""], ["null", null]] as [string, any][]) {
      ok(logSourceCreateSchema.safeParse({ ...VALID_SOURCE, sourceIp: v }).success, `sourceIp ${label} still accepted (field is optional)`);
    }
    // A validation error must never quote token material back to the caller.
    const err = logSourceCreateSchema.safeParse({ ...VALID_SOURCE, sourceIp: "not-an-ip", pollCredentials: { authType: "bearer" as const, token: "SUPER-SECRET-TOKEN" } });
    ok(!err.success && !JSON.stringify(err.success ? {} : err.error.issues).includes("SUPER-SECRET-TOKEN"),
       "the sourceIp rejection carries no credential material");

    // ── E. Route wiring (STRUCTURAL — see the header) ───────────────────────
    console.log("\n── E. route wiring (structural AST check, not execution) ──");
    checkWiring();

    console.log("\n═══════════════════════════════════════════════════");
    console.log(`  v78 network-input validation gate: ${passed} passed, ${failed} failed`);
    console.log("═══════════════════════════════════════════════════");
    if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
    console.log("\n✅ Asset, segment and log-source inputs are validated on every ingress path checked.");
  });
}

/**
 * Walk the AST of each route registration and assert the handler body names the
 * strict schema and a 400. Scoped to the individual `app.<verb>('<path>', …)` call
 * so it cannot pass on an unrelated match elsewhere in a 13,000-line file — the
 * failure mode of the file-wide assertion this repo has shipped before.
 */
function checkWiring() {
  // The route corpus, not routes.ts alone: the network-asset handlers moved to
  // server/routes/networkAssets.ts in the split, and a finder pinned to one
  // file reported them "not located" while the wiring itself was intact.
  const corpus = routeSourceFiles().map((p) =>
    ts.createSourceFile(p, readFileSync(resolve(ROOT, p), "utf8"), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS));

  /** Body text of the handler registered for `verb` on a path matching `pathRe`. */
  function handlerBody(source: ts.SourceFile, verb: string, pathRe: RegExp): string | null {
    let found: string | null = null;
    const visit = (node: ts.Node) => {
      if (found) return;
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)
          && node.expression.name.text === verb && node.expression.expression.getText(source) === "app") {
        const first = node.arguments[0];
        const paths = first
          ? (ts.isArrayLiteralExpression(first) ? first.elements.map((e) => e.getText(source)) : [first.getText(source)])
          : [];
        if (paths.some((p) => pathRe.test(p))) {
          const handler = node.arguments[node.arguments.length - 1];
          if (handler) found = handler.getText(source);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
    return found;
  }

  const cases: [string, RegExp, string, string][] = [
    ["post", /^'\/api\/network-assets'$/, "insertNetworkAssetSchema", "POST /api/network-assets"],
    ["patch", /^'\/api\/network-assets\/:id'$/, "patchNetworkAssetSchema", "PATCH /api/network-assets/:id"],
    ["post", /^'\/api\/network-segments'$/, "insertNetworkSegmentSchema", "POST /api/network-segments"],
    ["patch", /^'\/api\/network-segments\/:id'$/, "patchNetworkSegmentSchema", "PATCH /api/network-segments/:id"],
    ["post", /^'\/api\/network-assets\/import-csv'$/, "insertNetworkAssetSchema", "POST /api/network-assets/import-csv"],
  ];
  for (const [verb, pathRe, schema, label] of cases) {
    const body = corpus.reduce<string | null>((f, src) => f ?? handlerBody(src, verb, pathRe), null);
    ok(body !== null, `${label} handler located in the AST`);
    if (!body) continue;
    ok(body.includes(schema), `${label} parses the body with ${schema}`);
    ok(/status\(400\)/.test(body), `${label} answers a validation failure with 400`);
    // The 400 must be decided BEFORE storage is written, so a rejected request
    // cannot half-write over a previously valid row.
    const writeIdx = body.search(/storage\.(create|update)Network(Asset|Segment)\(/);
    const guardIdx = body.search(/status\(400\)/);
    ok(writeIdx === -1 || (guardIdx !== -1 && guardIdx < writeIdx), `${label} rejects before it writes to storage`);
  }

  const siemSrc = readFileSync(resolve(ROOT, "server/routes/productionSiem.ts"), "utf8");
  ok(/sourceIp:\s*z\.preprocess\(/.test(siemSrc) && /refine\(isIpOrCidr/.test(siemSrc),
     "log-source sourceIp is declared with the shared isIpOrCidr refinement");
  ok(!/sourceIp:\s*z\.string\(\)\.max\(255\)\.optional\(\)\.nullable\(\),/.test(siemSrc),
     "the unvalidated sourceIp declaration is gone");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
