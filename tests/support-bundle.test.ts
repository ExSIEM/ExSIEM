// Test bed for the support bundle.
//
// The bundle runs ~46 shell commands on a production system that is already
// having a bad day, then ships the result to a third party. Two things must be
// true and are asserted here above all else:
//
//   1. EVERY command is READ-ONLY. A diagnostic tool that modifies the system it
//      is diagnosing is worse than no tool. This is checked mechanically against
//      the registry, so a destructive command cannot be added by accident.
//   2. EVERY command is BOUNDED. A command that hangs takes the bundle with it,
//      and the moment you need a bundle is the moment things are already hanging.
//
// The rest covers log discovery — which replaced a hardcoded directory list
// precisely because the log you need is always the one that was not on it.
//
// Run:  npx tsx tests/support-bundle.test.ts
//       npm run test:health
//
//Stump Industries, LLC
import fs from "fs";
import os from "os";
import path from "path";
import {
  runCommand, discoverLogFiles, extraLogLocations, commandRegistry,
  buildInventory, collectDatabaseInventory, BUNDLE_SCHEMA_VERSION, DB_QUERIES,
} from "../tools/support-bundle.mjs";

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; return; }
  failures.push(`${name}${detail ? ` — ${detail}` : ""}`);
}
function eq(name: string, actual: unknown, expected: unknown) {
  check(name, Object.is(actual, expected), `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}

console.log("\n═══ support bundle ═══\n");

// ── 1. Every command is read-only ────────────────────────────────────────────
// The safety gate. Asserted mechanically so that adding a destructive command
// to the registry fails the build rather than quietly shipping.
{
  const registry = commandRegistry({ hours: 24 });
  check("1a the registry is populated", registry.length > 30, `${registry.length} commands`);

  // Verbs that mutate. Matched as whole words at a command position so that
  // `systemctl status` and `--no-restart` do not trip it.
  const DESTRUCTIVE = [
    /\brm\s/, /\brmdir\b/, /\bmv\s/, /\bdd\s/, /\bmkfs/, /\bfdisk\b/, /\bshred\b/, /\btruncate\b/,
    /\bchmod\s/, /\bchown\s/, /\bkill\b/, /\bpkill\b/, /\bkillall\b/, /\breboot\b/, /\bshutdown\b/,
    /systemctl\s+(start|stop|restart|reload|enable|disable|mask)/,
    /\bdocker\s+(rm|kill|stop|start|restart|prune|exec)/,
    /\bkubectl\s+(delete|apply|edit|patch|scale|drain)/,
    /\bapt(-get)?\s+(install|remove|purge|upgrade)/, /\byum\s+(install|remove)/, /\bnpm\s+(install|i|ci|uninstall)/,
    /\bpsql[^|]*-c\s+["']?\s*(INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER|CREATE)/i,
    /\bredis-cli[^|]*\s(FLUSHALL|FLUSHDB|CONFIG\s+SET|DEBUG|SHUTDOWN)/i,
    /\biptables\s+-[AIDF]/, /\bnft\s+(add|delete|flush)/,
    />\s*\/(?!dev\/null)/,          // redirect to a real file
    />>/,                            // append to a file
  ];

  for (const entry of registry) {
    for (const pattern of DESTRUCTIVE) {
      check(`1b ${entry.group}/${entry.name} is read-only`, !pattern.test(entry.cmd),
        `matched ${pattern} in: ${entry.cmd.slice(0, 120)}`);
    }
  }

  // Structural completeness — every entry must be documented and placed.
  for (const entry of registry) {
    check(`1c ${entry.name} declares a group`, typeof entry.group === "string" && entry.group.length > 0);
    check(`1d ${entry.name} declares why it exists`, typeof entry.why === "string" && entry.why.length > 10, entry.why);
    check(`1e ${entry.name} has a command`, typeof entry.cmd === "string" && entry.cmd.length > 0);
  }

  // No duplicate destinations — two entries writing the same file means one is
  // silently lost.
  const paths = registry.map((e) => `${e.group}/${e.name}`);
  eq("1f no two commands write the same file", new Set(paths).size, paths.length);

  // Anything that can be enormous must carry its own bound.
  const unbounded = registry.filter((e) =>
    /journalctl|dmesg|docker events|kubectl get events/.test(e.cmd) &&
    !/--lines|--since|tail|head|-n \d/.test(e.cmd));
  eq("1g every potentially huge command is explicitly bounded", unbounded.length, 0);
}

// ── 2. runCommand is bounded and honest ──────────────────────────────────────
{
  const ok = runCommand("echo hello");
  check("2a a successful command returns its output", ok.output.includes("hello"), ok.output);
  eq("2b and is marked ok", ok.ok, true);

  // A non-zero exit is still informative — `systemctl status` returns 3 for a
  // stopped unit, and that IS the answer. Output must survive.
  const failed = runCommand("echo partial-output; exit 3");
  eq("2c a non-zero exit is reported", failed.ok, false);
  eq("2d with the exit code", failed.exitCode, 3);
  check("2e and its output is KEPT, not discarded", failed.output.includes("partial-output"), failed.output);

  // The bound that matters most: a hang must not take the bundle with it.
  const started = Date.now();
  const hung = runCommand("sleep 30", { timeoutMs: 2000 });
  const elapsed = Date.now() - started;
  check("2f a hanging command is killed", elapsed < 8000, `took ${elapsed}ms`);
  eq("2g and reported as failed", hung.ok, false);

  // Output caps, declared rather than silent.
  const big = runCommand("head -c 200000 /dev/zero | tr '\\0' 'x'", { maxBytes: 4096 });
  check("2h oversized output is capped", big.output.length <= 4096 + 200, `${big.output.length} bytes`);
  check("2i and the truncation is declared in the output", /truncated/i.test(big.output), big.output.slice(-120));

  const missing = runCommand("definitely-not-a-real-command-xyz");
  eq("2j a missing binary does not throw", missing.ok, false);
  check("2k it is recorded as a failure", typeof missing.error === "string" || missing.exitCode !== null);
}

// ── 3. Log discovery ─────────────────────────────────────────────────────────
// The reason this replaced a hardcoded list: a service nobody anticipated must
// still be collected.
{
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-discover-"));
  fs.mkdirSync(path.join(root, "postgresql"));
  fs.mkdirSync(path.join(root, "some-vendor-agent"));      // nobody put this on a list
  fs.mkdirSync(path.join(root, "nested", "deep"), { recursive: true });

  fs.writeFileSync(path.join(root, "syslog"), "line\n");
  fs.writeFileSync(path.join(root, "postgresql", "postgresql-16-main.log"), "line\n");
  fs.writeFileSync(path.join(root, "some-vendor-agent", "agent.log"), "line\n");
  fs.writeFileSync(path.join(root, "nested", "deep", "buried.log"), "line\n");
  fs.writeFileSync(path.join(root, "app.jsonl"), "{}\n");
  // Things that must be skipped
  fs.writeFileSync(path.join(root, "wtmp"), "\x00\x01binary");
  fs.writeFileSync(path.join(root, "old.log.gz"), "compressed");
  fs.writeFileSync(path.join(root, "app.log.1"), "rotated");
  fs.writeFileSync(path.join(root, "empty.log"), "");
  fs.writeFileSync(path.join(root, "notes.txt"), "not a log");
  fs.symlinkSync(path.join(root, "syslog"), path.join(root, "syslog-link"));

  const { found, skipped } = discoverLogFiles(root);
  const names = found.map((f) => path.basename(f.file));

  check("3a a log in the root is found", names.includes("syslog"), names.join(","));
  check("3b a log in a known service dir is found", names.includes("postgresql-16-main.log"), names.join(","));
  check("3c a log from a service NOBODY listed is found", names.includes("agent.log"), names.join(","));
  check("3d a nested log is found", names.includes("buried.log"), names.join(","));
  check("3e .jsonl is recognised as a log", names.includes("app.jsonl"), names.join(","));

  check("3f binary files are skipped", !names.includes("wtmp"));
  check("3g compressed archives are skipped", !names.some((n) => n.endsWith(".gz")));
  check("3h rotated files are skipped", !names.includes("app.log.1"));
  check("3i empty files are skipped", !names.includes("empty.log"));
  check("3j non-log files are skipped", !names.includes("notes.txt"));
  // Symlinks would double-count: ExSIEM.log is itself a symlink to the dated file.
  check("3k symlinks are not followed", !names.includes("syslog-link"), names.join(","));
  check("3l skips are counted, not silent", skipped.compressed > 0, JSON.stringify(skipped));

  // Grouping drives the archive layout, so a discovered service lands in its
  // own directory without anyone naming it.
  const agent = found.find((f) => path.basename(f.file) === "agent.log");
  eq("3m files are grouped by their directory", agent?.group, "some-vendor-agent");
  const rootLog = found.find((f) => path.basename(f.file) === "syslog");
  eq("3n root-level logs group as 'system'", rootLog?.group, "system");

  // Depth is bounded so a pathological tree cannot stall the bundle.
  const shallow = discoverLogFiles(root, { maxDepth: 0 });
  check("3o depth is honoured", !shallow.found.some((f) => f.file.includes("nested")), "found a nested file at depth 0");

  const capped = discoverLogFiles(root, { maxFiles: 2 });
  check("3p the file cap is honoured", capped.found.length <= 2, `${capped.found.length}`);
  eq("3q and hitting it is declared", capped.truncated, true);

  eq("3r a missing root does not throw", discoverLogFiles(path.join(root, "nope")).found.length, 0);

  fs.rmSync(root, { recursive: true, force: true });
}

// ── 4. Inventory ─────────────────────────────────────────────────────────────
// This is what makes a bundle diagnosable months later by someone who has never
// seen the deployment.
{
  const inv = await buildInventory({ hours: 24 });

  check("4a the product version is recorded", typeof inv.platform.version === "string", JSON.stringify(inv.platform.version));
  eq("4b the component is identified", inv.platform.component, "platform");
  check("4c the git commit is recorded", typeof inv.platform.build.commit === "string" || inv.platform.build.commit === null);
  check("4d a modified working tree is flagged", typeof inv.platform.build.dirty === "boolean");
  check("4e the node version is recorded", inv.runtime.node.startsWith("v"), inv.runtime.node);
  check("4f dependencies are inventoried", Object.keys(inv.dependencies).length > 50, `${Object.keys(inv.dependencies).length}`);

  // Declared vs installed is the point — the gap between them is a real and
  // frequent cause of "it works on my machine".
  const sample = Object.values(inv.dependencies)[0] as any;
  check("4g each dependency records the declared version", typeof sample.declared === "string");
  check("4h and what is actually installed", "installed" in sample);

  check("4i the deployment mode is recorded", typeof inv.deployment.mode === "string");
  check("4j the cpu count is recorded", typeof inv.host.cpuCount === "number" && inv.host.cpuCount > 0);

  // Identity that correlates without identifying.
  check("4k the deployment id is stable and short", /^[0-9a-f]{12}$/.test(inv.deployment.deploymentId), inv.deployment.deploymentId);
  check("4l the hostname is hashed, not sent", /^[0-9a-f]{12}$/.test(inv.host.hostnameHash), inv.host.hostnameHash);
  check("4m the raw hostname never appears in the inventory",
    !JSON.stringify(inv).includes(os.hostname()) || os.hostname().length < 4,
    "raw hostname found in inventory");

  // Secrets: presence, never value.
  eq("4n license presence is a boolean, not a value", typeof inv.deployment.licenseConfigured, "boolean");
  const serialised = JSON.stringify(inv);
  for (const name of ["FIELD_ENCRYPTION_KEY", "SESSION_SECRET", "CLUSTER_KEY"]) {
    const value = process.env[name];
    if (value && value.length > 6) {
      check(`4o ${name}'s value is not in the inventory`, !serialised.includes(value));
    }
  }
  check("4p secret variables appear only as withheld",
    Object.values(inv.configuration.withheld).every((v: any) => /^set \(\d+ chars\)$/.test(v)),
    JSON.stringify(Object.entries(inv.configuration.withheld).slice(0, 3)));
}

// ── 5. Database inventory ────────────────────────────────────────────────────
{
  check("5a every query is documented", DB_QUERIES.every((q: any) => q.why && q.why.length > 10));
  check("5b every query has a name", DB_QUERIES.every((q: any) => typeof q.name === "string" && q.name.length > 0));
  eq("5c query names are unique", new Set(DB_QUERIES.map((q: any) => q.name)).size, DB_QUERIES.length);

  // Read-only, again asserted mechanically. These run against a customer's
  // production database.
  for (const q of DB_QUERIES as any[]) {
    check(`5d "${q.name}" is a SELECT`, /^\s*SELECT/i.test(q.sql), q.sql.slice(0, 60));
    check(`5e "${q.name}" does not mutate`,
      !/\b(INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|COPY)\b/i.test(q.sql),
      q.sql.slice(0, 80));
  }

  // Row COUNTS on a real deployment can run for minutes; estimates are instant.
  // A count(*) over security_events would make the bundle time out on exactly
  // the busiest systems, which are the ones most likely to need it.
  const scale = (DB_QUERIES as any[]).find((q) => q.name === "exsiem-scale");
  check("5f the event table uses an estimate, not count(*)",
    /reltuples/.test(scale.sql) && !/count\(\*\)\s*\)?\s*FROM\s+security_events/i.test(scale.sql),
    scale.sql);
  // reltuples is -1 before the first ANALYZE; -1 in a report reads as a bug.
  check("5g a never-analyzed table reports NULL rather than -1",
    /reltuples\s*<\s*0/.test(scale.sql), scale.sql);

  // The no-database path is the common one when things are broken.
  const saved = process.env.DATABASE_URL;
  delete process.env.DATABASE_URL;
  const none = await collectDatabaseInventory();
  eq("5h a missing DATABASE_URL is handled", none.available, false);
  check("5i and explained", typeof none.error === "string" && none.error.length > 0, none.error ?? "");
  if (saved !== undefined) process.env.DATABASE_URL = saved;
}

// ── 6. Bundle schema ─────────────────────────────────────────────────────────
// Bundles outlive the code that made them. A reader written next year has to be
// able to tell what it is looking at.
{
  check("6a the schema is versioned", typeof BUNDLE_SCHEMA_VERSION === "number" && BUNDLE_SCHEMA_VERSION >= 1);
}

// ── 7. Extra log locations ───────────────────────────────────────────────────
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-extra-"));
  const found = extraLogLocations(dir);
  check("7a it returns a list without throwing", Array.isArray(found));
  check("7b every entry names a real file", found.every((f: any) => { try { return fs.statSync(f.file).isFile(); } catch { return false; } }));
  check("7c and is grouped", found.every((f: any) => typeof f.group === "string" && f.group.length > 0));

  // A path variable pointing at a secret file must never be read, even though
  // the variable names a path and paths are otherwise collected.
  const secretFile = path.join(dir, "master.key");
  fs.writeFileSync(secretFile, "SUPERSECRETKEYMATERIAL");
  process.env.EXSIEM_COLD_MASTER_KEY_FILE = secretFile;
  const withSecret = extraLogLocations(dir);
  delete process.env.EXSIEM_COLD_MASTER_KEY_FILE;
  check("7d a *_KEY_FILE path is never collected",
    !withSecret.some((f: any) => f.file === secretFile),
    JSON.stringify(withSecret.map((f: any) => f.file)));

  fs.rmSync(dir, { recursive: true, force: true });
}

// ── Result ───────────────────────────────────────────────────────────────────

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) {
  console.log(`✓ support bundle: ${passed} assertions passed`);
  process.exit(0);
} else {
  console.log(`✗ support bundle: ${failures.length} failed, ${passed} passed\n`);
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}
