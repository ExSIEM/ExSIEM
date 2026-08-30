/**
 * An authorization lookup that cannot answer must DENY.
 *
 * `getAllowedModelIds()` and `getAllowedTaskTypes()` both returned
 * `Set<string> | null`, where `null` meant "no rows, therefore unrestricted".
 * Both also returned `null` from their catch blocks, so `null` equally meant
 * "the query threw and we have no idea". Every consumer read it the first way:
 *
 *     const allowed = await getAllowedModelIds(userId);
 *     if (allowed) enabled = enabled.filter(m => allowed.has(m.id));
 *     …
 *     return allowed == null || allowed.has(taskType);   // ← task ACL
 *
 * So a user deliberately confined to one approved model — for data residency,
 * for cost, for an approved-provider policy — silently gained the entire tenant
 * model set during an ACL-table or database error, and a user confined to
 * `log_search` could invoke every AI task, in both cases at exactly the moment
 * the restriction mattered most. The model ACL's docstring defended this as
 * "fail-open to tenant scope — tenant isolation still applies". Tenant isolation
 * does still apply; it is not the boundary that failed.
 *
 * Worse, one path did not even need a restricted user to be mis-evaluated — it
 * skipped the evaluation. `getFallbackClient()` carried a deliberate
 * `if (allowed) return null` guard so a restricted user could never reach the
 * process-level ANTHROPIC_API_KEY, with a comment saying so. But
 * `storage.getAiModels()` sat inside the same try, one line ABOVE where the ACL
 * was read, and the enclosing catch returned that environment client
 * unconditionally. A storage failure therefore reached the catch before the ACL
 * was consulted at all, and the restricted user's prompt went to the platform
 * key: the one model outside every allowlist, selected by the error path.
 *
 * And the writes were not atomic. setUserModelAccess/setUserTaskAccess issued an
 * autocommitted DELETE and then separate INSERTs, over a model where no rows
 * means unrestricted — so an insert that failed after the delete committed did
 * not merely fail, it removed the restriction it was replacing. The API returned
 * an error while the authorization state had already been widened.
 *
 * Usage: npx tsx tests/ai-acl-fails-closed.test.ts
 */
import { readFileSync, writeFileSync, unlinkSync } from "fs";
import { execFileSync } from "child_process";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { randomBytes } from "crypto";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

async function main(): Promise<void> {
  const st: any = await import("../server/aiAclState");
  const modelAcl = read("server/aiModelAcl.ts");
  const taskAcl = read("server/aiTaskAcl.ts");
  const provider = read("server/aiModelProvider.ts");

  console.log("\n=== the three answers are three values, not two ===");
  {
    ok(typeof st.aclPermits === "function" && typeof st.aclFilter === "function",
      "an explicit ACL state module exists");
    const unrestricted = { status: "unrestricted" };
    const restricted = { status: "restricted", allowed: new Set(["m1"]) };
    const unavailable = { status: "unavailable", reason: "connection refused" };

    ok(st.aclPermits(unrestricted, "m9") === true, "unrestricted permits anything");
    ok(st.aclPermits(restricted, "m1") === true, "restricted permits what is granted");
    ok(st.aclPermits(restricted, "m9") === false, "…and nothing else");
    ok(st.aclPermits(unavailable, "m1") === false,
      "UNAVAILABLE permits nothing — this is the whole fix, and the old `null` returned true here");

    ok(st.aclFilter(unrestricted, [{ id: "a" }, { id: "b" }], (x: any) => x.id).length === 2,
      "filtering under unrestricted keeps every candidate");
    ok(st.aclFilter(restricted, [{ id: "m1" }, { id: "m2" }], (x: any) => x.id).length === 1,
      "…under restricted keeps only the grant");
    ok(st.aclFilter(unavailable, [{ id: "m1" }, { id: "m2" }], (x: any) => x.id).length === 0,
      "…and under unavailable keeps NOTHING, rather than everything");

    ok(st.aclIsKnownUnrestricted(unrestricted) === true, "only a positive determination counts as unrestricted");
    ok(st.aclIsKnownUnrestricted(unavailable) === false, "…and 'we could not tell' does not");
    ok(st.aclIsKnownUnrestricted(restricted) === false, "…nor does a restriction");
  }

  console.log("\n=== both lookups report the failure instead of hiding it ===");
  {
    for (const [name, src] of [["model", modelAcl], ["task", taskAcl]] as const) {
      ok(/status: "unavailable", reason/.test(src),
        `the ${name} ACL returns an explicit unavailable state on a query error`);
      ok(/log\.error\(`\w+ ACL lookup failed/.test(src),
        `…at error level, because it now denies — the ${name} ACL logged this at warn and carried on`);
      ok(!/catch \(e: any\) \{ log\.warn\([^)]*\); return null; \}/.test(src),
        `…and no longer returns null from its catch (${name})`);
    }
    // Assert the ROUTING, not the argument expression. This used to require the
    // literal `aclPermits(await getTaskAclState(userId), taskType)`, so v79's
    // `taskType ?? ""` turned it red while the property it names — an unreadable
    // ACL denies — was not merely intact but stronger (see the behavioural
    // section at the end of this file: the old short-circuit ALLOWED an unnamed
    // task even on an unreadable ACL, because it returned before consulting the
    // tri-state at all).
    ok(/return aclPermits\(await getTaskAclState\(userId\),/.test(taskAcl),
      "isTaskAllowedForUser routes through the tri-state, so an unreadable ACL denies the task");
    // The v79 regression guard: an absent task must not short-circuit to allowed.
    // `if (!userId || !taskType) return true;` is how a caller that named no task
    // skipped the check entirely rather than failing it (V79-CR-002).
    ok(!/if \(!userId \|\| !taskType\) return true;/.test(taskAcl),
      "…and an ABSENT taskType no longer short-circuits to allowed");
    ok(!/allowed == null \|\| allowed\.has\(taskType\)/.test(taskAcl),
      "…and the `null means allowed` expression is gone");
  }

  console.log("\n=== a management read never renders an unreadable ACL as 'unrestricted' ===");
  {
    // listUserModelAccess/listUserTaskAccess return [] for an unrestricted user,
    // and [] is exactly how the admin UI spells "no restriction". Returning []
    // for an ERROR would show an administrator a user with no restrictions who
    // in fact has some.
    for (const [name, src] of [["model", modelAcl], ["task", taskAcl]] as const) {
      ok(/if \(state\.status === "unavailable"\) throw new Error\(`\w+ ACL unavailable/.test(src),
        `listUser${name === "model" ? "Model" : "Task"}Access throws rather than returning an empty grant set`);
    }
  }

  console.log("\n=== the environment key is unreachable unless the user is KNOWN unrestricted ===");
  {
    const fb = provider.slice(provider.indexOf("async getFallbackClient"), provider.indexOf("async testModel"));
    ok(/const acl = await getModelAclState\(userId\);[\s\S]{0,220}try \{/.test(fb),
      "the ACL is resolved BEFORE the try, so the catch can see it");
    ok(/if \(acl\.status === "unavailable"\)[\s\S]{0,180}return null;[\s\S]{0,40}try \{/.test(fb),
      "…an unavailable ACL denies before any model lookup runs");
    ok(/if \(!aclIsKnownUnrestricted\(acl\)\) return null;/.test(fb),
      "the happy path reaches the environment key only for a known-unrestricted user");

    // THE BYPASS. This is the assertion that would have caught the original.
    const catchBlock = fb.slice(fb.indexOf("} catch (error)"));
    ok(/aclIsKnownUnrestricted\(acl\)/.test(catchBlock),
      "the ERROR path checks the ACL too — it returned the environment client unconditionally");
    const denyIdx = catchBlock.indexOf("aclIsKnownUnrestricted");
    const keyIdx = catchBlock.indexOf("process.env.ANTHROPIC_API_KEY");
    ok(denyIdx > 0 && keyIdx > 0 && denyIdx < keyIdx,
      "…and checks it BEFORE reading the key, not after");
  }

  console.log("\n=== every other model-selection path denies on an unreadable ACL ===");
  {
    // Four sites read the ACL. A fix that covered only the famous one would
    // leave the escalation chain and the tier router fail-open.
    ok((provider.match(/getModelAclState\(/g) ?? []).length >= 4,
      `all model-selection sites resolve the tri-state  [${(provider.match(/getModelAclState\(/g) ?? []).length} sites]`);
    ok(!/getAllowedModelIds/.test(provider),
      "…and the fail-open helper is gone from the provider entirely");
    ok((provider.match(/status === "unavailable"\) return \[\]/g) ?? []).length >= 2,
      "listEnabledConfigs and the tier router return NO candidates on an unreadable ACL");
  }

  console.log("\n=== an ACL replacement cannot half-happen ===");
  {
    for (const [name, src] of [["model", modelAcl], ["task", taskAcl]] as const) {
      const fn = src.slice(src.indexOf(`export async function setUser${name === "model" ? "Model" : "Task"}Access`));
      ok(/await db\.transaction\(async \(tx: typeof db\) => \{/.test(fn),
        `setUser${name === "model" ? "Model" : "Task"}Access runs delete-then-insert in ONE transaction`);
      ok(/tx\.execute\(sql`\s*DELETE FROM/.test(fn) && /tx\.execute\(sql`\s*INSERT INTO/.test(fn),
        `…with both statements inside it (${name})`);
      ok(!/^\s*await db\.execute\(sql`DELETE FROM ai_\w+_user_access/m.test(fn),
        `…and no autocommitted delete survives (${name})`);
    }
  }

  // ── BEHAVIOURAL: an unreadable ACL actually denies ────────────────────────
  //
  // Everything above this line reads source text. That is a weak way to hold the
  // single most important claim in this file, and v79 showed why: a pin on the
  // exact argument expression went red for a change that STRENGTHENED the
  // property. So the property is now executed, in a child process whose
  // DATABASE_URL points at a port nothing listens on — the honest way to make the
  // lookup genuinely unanswerable rather than mocking the answer.
  console.log("\n=== an unreadable ACL denies, for real (child process, unreachable DB) ===");
  {
    const probe = `
      import { randomBytes } from "crypto";
      process.env.DATABASE_URL = "postgresql://nobody:nobody@127.0.0.1:1/nope";
      process.env.SESSION_SECRET = randomBytes(48).toString("hex");
      process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
      const { isTaskAllowedForUser, getTaskAclState } = await import(${JSON.stringify(join(ROOT, "server/aiTaskAcl.ts"))});
      const out = {
        state:   (await getTaskAclState("probe-user")).status,
        named:   await isTaskAllowedForUser("probe-user", "dashboard_generation"),
        unnamed: await isTaskAllowedForUser("probe-user", undefined),
        empty:   await isTaskAllowedForUser("probe-user", ""),
        noUser:  await isTaskAllowedForUser(null, "dashboard_generation"),
      };
      console.log("__PROBE__" + JSON.stringify(out));
      process.exit(0);
    `;
    const probeFile = join(tmpdir(), `acl-probe-${Date.now()}.mts`);
    writeFileSync(probeFile, probe);
    let out = "";
    try {
      out = execFileSync("npx", ["tsx", probeFile], { encoding: "utf8", timeout: 120000, stdio: ["ignore", "pipe", "ignore"] });
    } catch (e: any) {
      out = String(e?.stdout ?? "");
    } finally {
      try { unlinkSync(probeFile); } catch { /* best effort */ }
    }
    const line = out.split("\n").find((l) => l.includes("__PROBE__"));
    const r = line ? JSON.parse(line.slice(line.indexOf("__PROBE__") + 9)) : null;
    ok(r !== null, `the probe reported a result${r ? "" : " — got: " + JSON.stringify(out.slice(-200))}`);
    if (r) {
      ok(r.state === "unavailable", `an unreachable database yields the 'unavailable' state (got ${r.state})`);
      ok(r.named === false, "unreadable ACL + a NAMED task → denied");
      // The one the old short-circuit got wrong: it returned true here without
      // ever consulting the tri-state.
      ok(r.unnamed === false, "unreadable ACL + an UNNAMED task → denied");
      ok(r.empty === false, "unreadable ACL + an empty task → denied");
      ok(r.noUser === true, "no userId at all → allowed (there is nobody to check)");
    }
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} ai-acl-fails-closed: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("FAILURES:\n - " + fails.join("\n - "));
    console.log("\nAn access-control check that cannot distinguish 'no restriction' from");
    console.log("'no answer' is not an access-control check.");
  }
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
