/** ExSIEM — release regression test. */
/**
 * A catalogued payload field is read at the spelling the catalogue advertises.
 *
 * WHAT WAS WRONG. `normalizeField` routed every dotted catalogue family to
 * `"np." + lower` — the LOWERCASED path. The normalizer stores a vendor's key
 * verbatim (`eventData[k] = String(v)`, server/logNormalizer.ts), so Windows
 * EventData lives at `winlog.event_data.SubjectUserName`, exactly as
 * server/dataFieldCatalog.ts advertises it. ExQL therefore read
 * `np.winlog.event_data.subjectusername`, a key no record has. Measured against
 * 12 seeded 4624 records that all carry SubjectUserName:
 *
 *     where winlog.event_data.SubjectUserName = u0 | count   →  0   (of 12)
 *     count by winlog.event_data.SubjectUserName             →  one null bucket
 *     table winlog.event_data.SubjectUserName                →  {}
 *
 * ONE HUNDRED AND ONE of the 1,068 catalogued fields carry an upper-case letter
 * and every one of them was affected — the whole 4624/4625/4688/4698 set:
 * SubjectUserName, TargetUserName, TargetDomainName, LogonType,
 * LogonProcessName, WorkstationName, IpAddress, FailureReason,
 * NewProcessName, ParentProcessName, CommandLine, ObjectName, ShareName,
 * ServiceName, ServiceFileName, TaskName, TaskContent, PrivilegeList,
 * MemberName, … These are the fields a Windows-centric SOC searches by, and a
 * positive filter on one matched nothing while reporting success.
 *
 * THE ASYMMETRY THAT PROVES WHICH SIDE WAS WRONG: the rule engine's
 * resolveEntryField (server/realtimePipeline.ts) reads the field text AS TYPED
 * against the same family whitelist, so the SAME name resolved in a correlation
 * rule — tests/catalog-fields-rule-resolution.test.ts pins that — and silently
 * failed in search. One catalogue, one whitelist, two answers.
 *
 * WHAT THIS PINS — the contract, not a list of names:
 *   1. every catalogued field carrying upper case resolves to ITS OWN spelling;
 *   2. the two surfaces AGREE: for every scalar dotted catalogue field, the path
 *      ExQL reads and the text the rule engine reads return the same injected
 *      value. This is the cross-surface check whose absence let the two drift;
 *   3. a lower-case spelling an analyst types still resolves (the catalogue
 *      canonicalizes it), and an UNCATALOGUED dotted path keeps the case typed;
 *   4. end to end over a live database: `where`, `count by` and `table` on the
 *      Windows family read the values the payload holds.
 *
 * Run: DATABASE_URL=… npx tsx tests/a-catalogued-field-keeps-its-case.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { randomBytes, randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the catalogued-field casing exercise")) process.exit(0);
// Real entropy: realtimePipeline pulls in server/auth, which refuses a
// repeated-character SESSION_SECRET at module load.
process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `exql-case-${randomUUID().slice(0, 8)}`;
const ROWS = 12;
const USERS = ["u0", "u1", "u2"];

/** A 4624-shaped normalized payload, keyed the way Windows sends it. */
const winPayload = (user: string) => ({
  event: { code: "4624", action: "logon", outcome: "success" },
  winlog: {
    event_id: "4624", channel: "Security",
    event_data: {
      SubjectUserName: user, TargetUserName: `${user}-target`, TargetDomainName: "CORP",
      LogonType: "3", WorkstationName: "WS-07", IpAddress: "10.0.0.5",
      NewProcessName: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd /c whoami",
    },
  },
  host: { name: "dc-01" },
});

async function seed(): Promise<void> {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "catalogued-field casing probe", `${TENANT}@example.test`]);
  const now = Date.now();
  for (let i = 0; i < ROWS; i++) {
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, normalized_payload)
       VALUES ($1,$2,$3,'winlog','info','authentication',$4,$5)`,
      [`${TENANT}-${i}`, TENANT, new Date(now - i * 60_000).toISOString(),
       `An account was successfully logged on (SubjectUserName=${USERS[i % 3]})`,
       JSON.stringify(winPayload(USERS[i % 3]))],
    );
  }
}

async function main(): Promise<void> {
  const { executeExQL, resolveExQLField } = await import("../server/exqlEngine");
  const { BUILT_IN_DATA_FIELDS, canonicalCatalogFieldName } = await import("../server/dataFieldCatalog");
  const { readPayloadPath } = await import("../server/exqlPayloadFields");
  const { resolveEntryField } = await import("../server/realtimePipeline");
  const run = async (q: string) => await executeExQL(q, TENANT) as any;

  try {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await seed();

    console.log("\n=== 1. a catalogued field resolves to ITS OWN spelling ===");
    {
      const mixedCase = BUILT_IN_DATA_FIELDS.filter((f) => /[A-Z]/.test(f.fieldName) && f.fieldName.includes("."));
      ok(mixedCase.length > 50,
        `the catalogue really does carry mixed-case paths to protect  [${mixedCase.length} of ${BUILT_IN_DATA_FIELDS.length}]`);
      const lowercased = mixedCase.filter((f) => resolveExQLField(f.fieldName) === `np.${f.fieldName.toLowerCase()}`
        && f.fieldName !== f.fieldName.toLowerCase());
      ok(lowercased.length === 0,
        `none of them is flattened to a lower-case path  [${lowercased.length}${lowercased.length ? ": " + lowercased.slice(0, 3).map((f) => f.fieldName).join(", ") : ""}]`);
      // The family that made this matter, named so a regression is unmistakable.
      ok(resolveExQLField("winlog.event_data.SubjectUserName") === "np.winlog.event_data.SubjectUserName",
        `winlog.event_data.SubjectUserName → ${resolveExQLField("winlog.event_data.SubjectUserName")}`);
      ok(resolveExQLField("winlog.event_data.subjectusername") === "np.winlog.event_data.SubjectUserName",
        `…and the lower-case spelling an analyst types lands on the same path  [${resolveExQLField("winlog.event_data.subjectusername")}]`);
      ok(canonicalCatalogFieldName("WINLOG.EVENT_DATA.COMMANDLINE") === "winlog.event_data.CommandLine",
        `the catalogue canonicalizes case-insensitively  [${canonicalCatalogFieldName("WINLOG.EVENT_DATA.COMMANDLINE")}]`);
      // An uncatalogued path is the vendor's to spell; keep it as typed.
      ok(resolveExQLField("winlog.event_data.VendorOnlyThing") === "np.winlog.event_data.VendorOnlyThing",
        `an uncatalogued dotted path keeps the case typed  [${resolveExQLField("winlog.event_data.VendorOnlyThing")}]`);
    }

    console.log("\n=== 2. the search surface and the rule surface AGREE on every field ===");
    {
      // Inject a known scalar at each catalogued path and ask BOTH resolvers for
      // it. The drift this closes is exactly a disagreement between these two.
      const scalars = BUILT_IN_DATA_FIELDS.filter((f) =>
        f.fieldName.includes(".") && !f.fieldName.startsWith("@") &&
        f.dataType !== "array" && f.dataType !== "object");
      const setPath = (obj: any, path: string, v: string) => {
        const parts = path.split(".");
        let cur = obj;
        for (const p of parts.slice(0, -1)) cur = (cur[p] ??= {});
        cur[parts[parts.length - 1]] = v;
      };
      const exqlBlind: string[] = [];
      const ruleBlind: string[] = [];
      const disagreed: string[] = [];
      let checked = 0;
      for (const f of scalars) {
        const np: any = {};
        const value = `v-${f.fieldName.length}`;
        setPath(np, f.fieldName, value);
        const resolved = resolveExQLField(f.fieldName);
        if (!resolved.startsWith("np.")) continue;   // column-mapped or ExNorm-aliased
        checked++;
        const exqlRead = readPayloadPath(np, resolved.slice(3));
        const ruleRead = resolveEntryField({ normalizedPayload: np } as any, f.fieldName);
        if (exqlRead !== value) exqlBlind.push(`${f.fieldName} → ${resolved}`);
        if (ruleRead !== value) ruleBlind.push(f.fieldName);
        if (String(exqlRead ?? "") !== String(ruleRead ?? "")) disagreed.push(f.fieldName);
      }
      ok(checked > 900, `the sweep reached the catalogue's payload fields  [${checked} checked]`);
      ok(exqlBlind.length === 0,
        `search reads every one at the path the catalogue advertises  [${exqlBlind.length}${exqlBlind.length ? ": " + exqlBlind.slice(0, 3).join("; ") : ""}]`);
      ok(ruleBlind.length === 0,
        `the rule engine reads every one too  [${ruleBlind.length}${ruleBlind.length ? ": " + ruleBlind.slice(0, 3).join("; ") : ""}]`);
      ok(disagreed.length === 0,
        `…and the two surfaces never disagree about a field's value  [${disagreed.length}${disagreed.length ? ": " + disagreed.slice(0, 5).join(", ") : ""}]`);
    }

    console.log("\n=== 3. end to end: a 4624 record is searchable by its own fields ===");
    {
      const all = await run("last 7d | count");
      ok(Number(all.rows?.[0]?.count) === ROWS, `${ROWS} Windows records seeded  [${all.rows?.[0]?.count}]`);

      const eq = await run("last 7d | where winlog.event_data.SubjectUserName = u0 | count");
      ok(Number(eq.rows?.[0]?.count) === ROWS / USERS.length,
        `where SubjectUserName = u0 finds its ${ROWS / USERS.length} records, not 0  [${eq.rows?.[0]?.count}]`);

      const grouped = await run("last 7d | count by winlog.event_data.SubjectUserName");
      const keys = (grouped.rows ?? []).map((r: any) => r["np.winlog.event_data.SubjectUserName"]).sort();
      ok(JSON.stringify(keys) === JSON.stringify(USERS),
        `count by SubjectUserName groups the three accounts  [${JSON.stringify(keys)}]`);
      ok(!(grouped.warnings ?? []).some((w: string) => w.startsWith("Grouped by ")),
        `…and is not reported as a field no row carries  [${JSON.stringify(grouped.warnings ?? [])?.slice(0, 90)}]`);

      const projected = await run("last 7d | table winlog.event_data.NewProcessName,winlog.event_data.CommandLine | head 1");
      ok(String(projected.rows?.[0]?.["winlog.event_data.NewProcessName"] ?? "").endsWith("cmd.exe")
        && String(projected.rows?.[0]?.["winlog.event_data.CommandLine"] ?? "").includes("whoami"),
        `a 4688 process pair projects its values  [${JSON.stringify(projected.rows?.[0])}]`);

      const lower = await run("last 7d | where winlog.event_data.subjectusername = u1 | count");
      ok(Number(lower.rows?.[0]?.count) === ROWS / USERS.length,
        `the lower-case spelling filters the same records  [${lower.rows?.[0]?.count}]`);

      const logonType = await run("last 7d | count by winlog.event_data.LogonType");
      ok((logonType.rows ?? []).length === 1 && logonType.rows[0]["np.winlog.event_data.LogonType"] === "3",
        `LogonType — the field every logon analysis starts from — groups  [${JSON.stringify(logonType.rows)}]`);
    }

    console.log("\n=== cleanup ===");
    await purgeTenant(pool as any, TENANT);
    const residue = await tenantResidue(pool as any, TENANT);
    ok(residue.total === 0, `no residue for ${TENANT}  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => undefined);
    await pool.end().catch(() => undefined);
  }

  console.log(`\n=== a-catalogued-field-keeps-its-case: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });
