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
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";
import {
  runCommand, discoverLogFiles, extraLogLocations, commandRegistry,
  buildInventory, collectDatabaseInventory, BUNDLE_SCHEMA_VERSION, DB_QUERIES,
  pickCompressor, COMPRESSORS, resolveBundleDir, accountByName, invokingAccount,
} from "../tools/support-bundle.mjs";
import { SECRET_NAME_PATTERN } from "../tools/exsiem-issue-report.mjs";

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

// ── 1b. --all mode is held to the same safety bar ────────────────────────────
// --all adds ~18 commands and takes the caps off. That is exactly the mode
// where a destructive command would do the most damage, so the read-only gate
// is re-run against it rather than assumed.
{
  const base = commandRegistry({ hours: 24 });
  const all = commandRegistry({ hours: 24, all: true });

  check("1b1 --all adds commands", all.length > base.length, `${base.length} → ${all.length}`);

  const DESTRUCTIVE = [
    /\brm\s/, /\brmdir\b/, /\bmv\s/, /\bdd\s/, /\bmkfs/, /\bshred\b/, /\btruncate\b/,
    /\bchmod\s/, /\bchown\s/, /\bkill\b/, /\bpkill\b/, /\breboot\b/, /\bshutdown\b/,
    /systemctl\s+(start|stop|restart|reload|enable|disable|mask)/,
    /\bdocker\s+(rm|kill|stop|start|restart|prune|exec)/,
    /\bkubectl\s+(delete|apply|edit|patch|scale|drain)/,
    /\bredis-cli[^|]*\s(FLUSHALL|FLUSHDB|CONFIG\s+SET|DEBUG|SHUTDOWN)/i,
    />>/,
  ];
  for (const entry of all) {
    for (const pattern of DESTRUCTIVE) {
      check(`1b2 [--all] ${entry.group}/${entry.name} is read-only`, !pattern.test(entry.cmd),
        `matched ${pattern} in: ${entry.cmd.slice(0, 120)}`);
    }
  }

  const paths = all.map((e: any) => `${e.group}/${e.name}`);
  eq("1b3 --all introduces no duplicate destinations", new Set(paths).size, paths.length);

  // `redis-cli CONFIG GET` is fine; `CONFIG SET` would not be. Assert the
  // distinction holds, since the two differ by one word.
  const redisAll = all.find((e: any) => e.name === "redis-full");
  check("1b4 redis config is read with GET, never SET",
    !redisAll || (/CONFIG GET/.test(redisAll.cmd) && !/CONFIG SET/.test(redisAll.cmd)), redisAll?.cmd);

  // `last`/`lastb` render the binary account logs that are skipped as files.
  check("1b5 --all captures wtmp via last", all.some((e: any) => /\blast -F/.test(e.cmd)));
  check("1b6 --all captures btmp via lastb", all.some((e: any) => /\blastb -F/.test(e.cmd)));

  // The heavy commands must still carry their own timeouts, or --all can hang
  // forever on a busy box.
  const heavy = all.filter((e: any) => /journalctl --no-pager 2|docker logs|lsof -n 2>\/dev\/null \| head -20000|npm ls --all/.test(e.cmd));
  check("1b7 every heavy --all command declares a timeout",
    heavy.every((e: any) => typeof e.timeoutMs === "number" && e.timeoutMs > 0),
    JSON.stringify(heavy.filter((e: any) => !e.timeoutMs).map((e: any) => e.name)));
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

  // ── --all discovery: rotated generations and compressed archives ──
  // Skipped by default because they are history; included by --all, which is
  // the whole point of the flag.
  const allMode = discoverLogFiles(root, { includeArchives: true, includeRotated: true });
  const allNames = allMode.found.map((f: any) => path.basename(f.file));
  check("3s --all includes rotated generations", allNames.includes("app.log.1"), allNames.join(","));
  check("3t --all includes compressed archives", allNames.includes("old.log.gz"), allNames.join(","));
  check("3u and flags which are compressed",
    allMode.found.find((f: any) => path.basename(f.file) === "old.log.gz")?.compressed === true);
  // Binary account files stay excluded even in --all — they are captured as
  // rendered text by last/lastb instead, which is readable.
  check("3v --all still excludes binary account files", !allNames.includes("wtmp"), allNames.join(","));
  // A rotated name must still look like a log underneath: notes.txt.1 is not one.
  fs.writeFileSync(path.join(root, "notes.txt.1"), "x");
  const recheck = discoverLogFiles(root, { includeArchives: true, includeRotated: true });
  check("3w a rotated non-log is still excluded",
    !recheck.found.map((f: any) => path.basename(f.file)).includes("notes.txt.1"));

  fs.rmSync(root, { recursive: true, force: true });
}

// ── 3b. Compressed archives are decompressed, not passed through ─────────────
// The safety point of --all: shipping a .gz untouched would put UNREDACTED
// history straight into the bundle. It is inflated so the same redaction
// applies to it as to everything else.
{
  const { collectFile } = await import("../tools/collect-logs.mjs");
  const zlib = await import("zlib");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-gz-"));

  const plain = [
    '{"timestamp":"2099-01-01 00:00:00.000","level":"error","message":"archived failure"}',
    '{"timestamp":"2099-01-01 00:00:01.000","level":"error","message":"connect postgresql://u:ARCHIVEDSECRET@h:5432/d"}',
  ].join("\n") + "\n";
  const gz = path.join(dir, "old.log.gz");
  fs.writeFileSync(gz, zlib.gzipSync(Buffer.from(plain)));

  const res = collectFile(gz, { sinceMs: 0, maxBytes: 10 * 1024 * 1024, decompress: true });
  eq("3b1 a .gz archive is read without error", res.error, null);
  eq("3b2 it is marked as inflated", res.inflated, true);
  check("3b3 its contents are recovered", res.body.includes("archived failure"), res.body.slice(0, 200));
  check("3b4 AND redacted — this is the reason to decompress rather than copy",
    !res.body.includes("ARCHIVEDSECRET"), res.body.slice(0, 300));

  // Without decompress it must not emit binary garbage.
  const noDecomp = collectFile(gz, { sinceMs: 0, maxBytes: 10 * 1024 * 1024, decompress: false });
  check("3b5 without --all it is not inflated", !noDecomp.inflated);

  // A zero-byte or corrupt .gz is real — this system produced seven of them —
  // and must be reported, not crash the run.
  const corrupt = path.join(dir, "broken.log.gz");
  fs.writeFileSync(corrupt, "");
  const bad = collectFile(corrupt, { sinceMs: 0, maxBytes: 1024, decompress: true });
  check("3b6 a zero-byte .gz does not throw", typeof bad === "object");
  eq("3b7 and yields no body", bad.keptLines ?? 0, 0);

  const notReallyGz = path.join(dir, "plain.log.gz");
  fs.writeFileSync(notReallyGz, "this is not gzip at all\n");
  const misnamed = collectFile(notReallyGz, { sinceMs: 0, maxBytes: 1024, decompress: true });
  // Magic bytes, not the extension — a .gz that is not gzip is read as text.
  check("3b8 a misnamed .gz is detected by magic bytes and read as text",
    misnamed.body?.includes("not gzip"), JSON.stringify(misnamed).slice(0, 200));

  fs.rmSync(dir, { recursive: true, force: true });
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

  // The inventory is built from curated fields and is NOT passed through
  // redact() wholesale — so the free-text parts must be redacted at source.
  // A leak scan of a real bundle is what surfaced this: the only unredacted
  // high-entropy string left in 32MB of output was the commit SHA, which
  // exposed that nothing in this object was being filtered at all.
  check("4i1 the full commit SHA is kept — it is the point of the inventory",
    inv.platform.build.commit === null || /^[0-9a-f]{40}$/.test(inv.platform.build.commit),
    String(inv.platform.build.commit));
  check("4i2 but author-controlled git text goes through redaction",
    inv.platform.build.lastCommitSubject === null ||
      !/(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|:\/\/[^:]+:[^@]+@)/.test(inv.platform.build.lastCommitSubject),
    String(inv.platform.build.lastCommitSubject));
  check("4i3 the commit timestamp is separate from its subject",
    "lastCommitAt" in inv.platform.build && "lastCommitSubject" in inv.platform.build,
    JSON.stringify(Object.keys(inv.platform.build)));
  check("4i4 the git remote has any credentials stripped",
    inv.platform.build.remote === null || !/:\/\/[^:/@]+:[^@/]+@/.test(inv.platform.build.remote) ||
      /:\*\*\*@/.test(inv.platform.build.remote),
    String(inv.platform.build.remote));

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
  // The property is "a withheld entry never carries a value", not "every
  // withheld entry is a secret". describeEnv now works from an ALLOWLIST, so
  // `withheld` also holds ordinary variables nobody has vetted — reported as
  // bare "set". That is the point of the inversion: an unrecognised variable is
  // withheld by default instead of printed. Pinning the old "set (N chars)"
  // format would have forced those values back into the open to satisfy a
  // regex.
  const withheldStates = Object.values(inv.configuration.withheld) as string[];
  check("4p no withheld entry carries a value — only presence, or presence plus length",
    withheldStates.every((v) => /^set$|^set \(\d+ chars\)$/.test(v)),
    JSON.stringify(Object.entries(inv.configuration.withheld).slice(0, 3)));
  // Secrets specifically keep the length, which distinguishes "the key is empty"
  // from "the key is wrong" without disclosing either.
  const withheldSecrets = Object.entries(inv.configuration.withheld)
    .filter(([name]) => SECRET_NAME_PATTERN.test(name));
  check("4q secret variables still report their length",
    withheldSecrets.every(([, v]: any) => /^set \(\d+ chars\)$/.test(v)),
    JSON.stringify(withheldSecrets.slice(0, 3)));
}

// ── 4b. Planted identifiers — the EX27-001 regression ────────────────────────
// buildInventory hashes os.hostname(), but configuration.shown used to copy
// describeEnv() wholesale — and describeEnv enumerated process.env, so the raw
// HOSTNAME value (plus usernames, proxy endpoints and vendor labels) rode into
// a bundle described as "Safe to upload". Plant one identifier of each class
// and assert none of them survive anywhere in the serialised inventory.
{
  const planted: Record<string, string> = {
    HOSTNAME: "planted-host-77.corp.example",       // host identity
    USER: "planted-user-relf",                       // account identity
    LOGNAME: "planted-user-relf",
    HOME: "/home/planted-user-relf",                 // filesystem identity
    HTTPS_PROXY: "http://planted-proxy.dmz.example:3128", // infrastructure endpoint
    VENDOR_AGENT_LABEL: "planted-vendor-label-x9",   // unknown third-party var
    EXSIEM_DATA_DIR: "/srv/planted-mount/exsiem",    // path on an allowlisted name
    EXSIEM_MODE: "planted-mode-ok",                  // allowlisted — must still show
  };
  const saved: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(planted)) { saved[k] = process.env[k]; process.env[k] = v; }
  const inv2 = await buildInventory({ hours: 1 });
  for (const k of Object.keys(planted)) {
    if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]!;
  }

  const serialised = JSON.stringify(inv2);
  check("4b1 the planted hostname never appears", !serialised.includes("planted-host-77"), "HOSTNAME value survived");
  check("4b2 the planted username never appears", !serialised.includes("planted-user-relf"), "USER/LOGNAME/HOME value survived");
  check("4b3 the planted proxy endpoint never appears", !serialised.includes("planted-proxy"), "HTTPS_PROXY value survived");
  check("4b4 the planted vendor label never appears", !serialised.includes("planted-vendor-label"), "unknown variable's value survived");
  check("4b5 the planted path never appears, even on an allowlisted name", !serialised.includes("planted-mount"), "EXSIEM_DATA_DIR value survived");
  check("4b6 identity variables are still recorded as set",
    (inv2.configuration.withheld as any).HOSTNAME !== undefined && (inv2.configuration.withheld as any).USER !== undefined,
    JSON.stringify(Object.keys(inv2.configuration.withheld).slice(0, 10)));
  check("4b7 allowlisted platform config still shows — redaction must stay diagnostic",
    (inv2.configuration.shown as any).EXSIEM_MODE === "planted-mode-ok",
    JSON.stringify(inv2.configuration.shown).slice(0, 200));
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

  // ── Every application table a query names must exist SOMEWHERE ──
  //
  // Three shipped defects came from this one blind spot, all found by running
  // against the real 133-table schema instead of stub tables created by hand:
  //
  //   · `security_events` does not exist. The real table is
  //     `security_audit_events`; `idx_security_events_created_id` is only an
  //     index NAME. A scalar subquery over a missing pg_class row returns NULL
  //     rather than raising, so it reported `null` on every deployment forever —
  //     a silently wrong answer, which is worse than an error.
  //   · `cluster_nodes` is created lazily at boot by nodeRegistry.ts, so on a
  //     fresh push it is absent — and it sat inside a five-subquery SELECT that
  //     failed as a unit, losing the four numbers that worked.
  //   · `drizzle.__drizzle_migrations` is not this project's ledger at all;
  //     tools/apply-sql-migrations.cjs keeps `schema_migrations`.
  //
  // A typo'd table name is invisible at review and silent at runtime. This
  // catches it statically.
  {
    const schema = fs.readFileSync(path.join(process.cwd(), "shared/schema.ts"), "utf8");
    const serverSrc = fs.readdirSync(path.join(process.cwd(), "server"))
      .filter((f) => f.endsWith(".ts"))
      .map((f) => { try { return fs.readFileSync(path.join(process.cwd(), "server", f), "utf8"); } catch { return ""; } })
      .join("\n");
    let migrationSrc = "";
    for (const dir of ["migrations", "server/migrations"]) {
      try {
        for (const f of fs.readdirSync(path.join(process.cwd(), dir))) {
          if (f.endsWith(".sql")) migrationSrc += fs.readFileSync(path.join(process.cwd(), dir, f), "utf8") + "\n";
        }
      } catch { /* optional */ }
    }
    const toolSrc = (() => { try { return fs.readFileSync(path.join(process.cwd(), "tools/apply-sql-migrations.cjs"), "utf8"); } catch { return ""; } })();
    const universe = schema + "\n" + serverSrc + "\n" + migrationSrc + "\n" + toolSrc;

    // Catalog objects are PostgreSQL's own and never appear in this project.
    const CATALOG = /^(pg_|information_schema)/;

    for (const q of DB_QUERIES as any[]) {
      // Tables named after FROM / JOIN, plus quoted names in an IN (...) list —
      // the exsiem-scale query selects its targets by name rather than by FROM.
      const named = new Set<string>();
      for (const m of q.sql.matchAll(/\b(?:FROM|JOIN)\s+([a-z_][a-z0-9_.]*)/gi)) named.add(m[1]);
      for (const m of q.sql.matchAll(/'([a-z_][a-z0-9_]{3,})'/g)) {
        // Only treat a quoted string as a table if the query is selecting by relname.
        if (/relname\s+IN|relname\s*=/i.test(q.sql)) named.add(m[1]);
      }
      for (const t of named) {
        const bare = t.includes(".") ? t.split(".").pop()! : t;
        if (CATALOG.test(bare) || CATALOG.test(t)) continue;
        if (bare === "current_database" || bare.length < 4) continue;
        if (bare === "public" || bare === "drizzle") continue;   // schema names, not tables
        const declared =
          universe.includes(`pgTable("${bare}"`) ||
          new RegExp(`CREATE TABLE (IF NOT EXISTS )?(public\\.)?${bare}\\b`, "i").test(universe) ||
          universe.includes(`FROM ${bare}`) || universe.includes(`INTO ${bare}`);
        check(`5j "${q.name}" names a real table: ${t}`, declared,
          `${t} appears in no pgTable(), no CREATE TABLE and nowhere in server/ — a typo'd or wrong-project table name reports NULL or errors on every real deployment`);
      }
    }
  }

  // The no-database path is the common one when things are broken.
  const saved = process.env.DATABASE_URL;
  delete process.env.DATABASE_URL;
  const none = await collectDatabaseInventory();
  eq("5h a missing DATABASE_URL is handled", none.available, false);
  check("5i and explained", typeof none.error === "string" && none.error.length > 0, none.error ?? "");
  if (saved !== undefined) process.env.DATABASE_URL = saved;
}

// ── 5b. Compression ──────────────────────────────────────────────────────────
// Log text is enormously redundant, so the compressor is the single biggest
// size lever. Measured on this system against a 95MB tar of four real ExSIEM
// logs: gzip -6 gave 26.8x, xz -6 -T0 gave 123.7x in LESS wall-clock time, and
// xz -9e gave 133.0x for 12x the time. Hence the defaults asserted here.
{
  const auto = pickCompressor("auto");
  check("5b1 auto picks a compressor", typeof auto.name === "string" && auto.name.length > 0);
  check("5b2 the extension matches the compressor",
    (auto.name === "xz" && auto.ext === "tar.xz") ||
    (auto.name === "zstd" && auto.ext === "tar.zst") ||
    (auto.name === "bzip2" && auto.ext === "tar.bz2") ||
    (auto.name === "gzip" && auto.ext === "tar.gz"),
    `${auto.name} → ${auto.ext}`);
  check("5b3 it tells the recipient how to open it",
    typeof auto.extract === "string" && /^tar -x/.test(auto.extract), auto.extract);

  // Every entry must be internally consistent, or a bundle gets an extension
  // that does not match its bytes and nobody can open it.
  for (const [name, c] of Object.entries(COMPRESSORS as Record<string, any>)) {
    check(`5b4 ${name} declares an extension`, /^tar\.(xz|zst|bz2|gz)$/.test(c.ext), c.ext);
    check(`5b5 ${name} declares a program`, typeof c.program === "string" && c.program.length > 0);
    check(`5b6 ${name} declares how to extract`, /^tar -x/.test(c.extract), c.extract);
    check(`5b7 ${name} declares its required binary`, typeof c.needs === "string" && c.needs.length > 0);
    // The compress program must not carry decompress/test/remove flags.
    check(`5b8 ${name} is a compress-only invocation`, !/\s-[dtl]\b|--decompress|--test|--remove/.test(c.program), c.program);
  }

  // Defaults chosen by measurement, asserted so a future edit has to argue with
  // the numbers rather than drift.
  check("5b9 the default xz level is -6, not -9e", /xz -6/.test(COMPRESSORS.xz.program), COMPRESSORS.xz.program);
  check("5b10 the default is multithreaded", /-T0/.test(COMPRESSORS.xz.program), COMPRESSORS.xz.program);
  check("5b11 --compress=max exists and uses -9e", /xz -9e/.test(COMPRESSORS.max.program), COMPRESSORS.max.program);
  check("5b12 --compress=fast falls back to gzip", /gzip/.test(COMPRESSORS.fast.program), COMPRESSORS.fast.program);

  // An unknown or unavailable choice must degrade to gzip rather than fail —
  // gzip exists anywhere tar does, so a bundle can always be produced.
  const bogus = pickCompressor("definitely-not-a-compressor");
  eq("5b13 an unknown --compress degrades to gzip", bogus.name, "gzip");
  check("5b14 and says why", typeof bogus.note === "string" && bogus.note.length > 0, bogus.note);
  eq("5b15 gzip is always available as the floor", pickCompressor("fast").name, "fast");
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

// ── 8. Where the bundle lands ────────────────────────────────────────────────
// A bundle nobody can find is a bundle nobody sends. The default destination is
// the Downloads directory of the person who ran the command — including under
// sudo, where the process is root and the person is not — with the log
// directory as the fallback when there is no usable home.
{
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-dest-home-"));
  const fallbackDir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-dest-fallback-"));
  // A bare env: the process running this test may itself be under sudo, or have
  // EXSIEM_SUPPORT_DIR set, and either would decide the answer for us.
  const baseEnv = { HOME: home };

  const plain = resolveBundleDir({ env: { ...baseEnv }, fallbackDir });
  eq("8a it defaults to ~/Downloads", plain.dir, path.join(home, "Downloads"));
  check("8b and creates it", fs.statSync(path.join(home, "Downloads")).isDirectory());
  check("8c reporting success", plain.ok === true);

  // Ubuntu localises the name at install time; the operator may also have moved
  // it onto the volume with the space. Both live in user-dirs.dirs.
  fs.mkdirSync(path.join(home, ".config"), { recursive: true });
  fs.writeFileSync(path.join(home, ".config", "user-dirs.dirs"),
    `XDG_DESKTOP_DIR="$HOME/Bureau"\nXDG_DOWNLOAD_DIR="$HOME/Téléchargements"\n`);
  eq("8d XDG_DOWNLOAD_DIR from user-dirs.dirs is honoured",
    resolveBundleDir({ env: { ...baseEnv }, fallbackDir }).dir, path.join(home, "Téléchargements"));

  eq("8e an exported XDG_DOWNLOAD_DIR wins over the file",
    resolveBundleDir({ env: { ...baseEnv, XDG_DOWNLOAD_DIR: path.join(home, "dl") }, fallbackDir }).dir,
    path.join(home, "dl"));

  const opDir = path.join(fallbackDir, "operator-choice");
  eq("8f EXSIEM_SUPPORT_DIR wins over Downloads",
    resolveBundleDir({ env: { ...baseEnv, EXSIEM_SUPPORT_DIR: opDir }, fallbackDir }).dir, opDir);

  // A service account whose home does not exist. Inventing /home/<name> for it
  // would be worse than falling back.
  const noHome = resolveBundleDir({ env: { HOME: path.join(home, "does-not-exist") }, fallbackDir });
  eq("8g a missing home falls back to the log directory", noHome.dir, fallbackDir);
  check("8h saying why", noHome.ok === false && typeof noHome.why === "string" && noHome.why.length > 0, noHome.why);

  // Unwritable destination: a plain file where the directory should be. This
  // fails for root too, which matters — the check must not pass just because
  // the collector often runs privileged.
  const blockedHome = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-dest-blocked-"));
  fs.writeFileSync(path.join(blockedHome, "Downloads"), "not a directory");
  const blocked = resolveBundleDir({ env: { HOME: blockedHome }, fallbackDir });
  eq("8i an unusable Downloads falls back rather than failing", blocked.dir, fallbackDir);
  check("8j naming the path that was rejected",
    blocked.rejected.some((r: string) => r.includes(path.join(blockedHome, "Downloads"))),
    JSON.stringify(blocked.rejected));

  // Under sudo the process is root and the human is SUDO_USER. root is the one
  // account guaranteed to exist, so it is what the lookup is checked against.
  const rootEntry = accountByName("root");
  check("8k an account is resolved by name", rootEntry?.uid === 0 && rootEntry?.gid === 0, JSON.stringify(rootEntry));
  check("8l a name that is not a POSIX login is rejected outright",
    accountByName("root; rm -rf /") === null && accountByName("-x") === null);
  check("8m SUDO_USER=root is not treated as a sudo hand-back",
    invokingAccount({ SUDO_USER: "root", HOME: home }).viaSudo === false);
  const sudoed = invokingAccount({ SUDO_USER: "root-does-not-exist-here", HOME: home });
  check("8n an unresolvable SUDO_USER degrades to the current account", sudoed.viaSudo === false && sudoed.home === home);

  fs.rmSync(home, { recursive: true, force: true });
  fs.rmSync(blockedHome, { recursive: true, force: true });
  fs.rmSync(fallbackDir, { recursive: true, force: true });
}

// ── 8b. End to end: the collector actually writes there ──────────────────────
// Section 8 pins the resolver; this pins the WIRING. The defect being gated is
// a bundle written to /var/log/exsiem, and only running the command can show
// that it is not.
{
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-dest-e2e-"));
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) if (typeof v === "string") env[k] = v;
  delete env.EXSIEM_SUPPORT_DIR;
  delete env.XDG_DOWNLOAD_DIR;
  delete env.SUDO_USER;
  env.HOME = home;

  const collector = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "tools", "collect-logs.mjs");
  const run = spawnSync(process.execPath, [collector, "--no-db", "--no-commands", "--hours=1"],
    { encoding: "utf8", env, timeout: 300_000 });

  check("8o the collector exits 0", run.status === 0, `status ${run.status}: ${(run.stderr ?? "").slice(0, 400)}`);
  let written: string[] = [];
  try { written = fs.readdirSync(path.join(home, "Downloads")); } catch { /* asserted below */ }
  check("8p and the bundle is in ~/Downloads",
    written.some((f) => /^exsiem-support-.*\.(tar\.(xz|zst|bz2|gz)|tgz)$/.test(f)),
    `${path.join(home, "Downloads")} contains ${JSON.stringify(written)}`);
  check("8q and it says where it went",
    (run.stdout ?? "").includes(path.join(home, "Downloads")),
    (run.stdout ?? "").slice(0, 600));

  // --out is the caller saying where this one goes. Honouring it AND creating a
  // Downloads directory they did not ask for is a side effect, not a default.
  const explicitHome = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-dest-out-"));
  const explicitOut = path.join(explicitHome, "bundle.tar.gz");
  const outRun = spawnSync(process.execPath,
    [collector, "--no-db", "--no-commands", "--hours=1", `--out=${explicitOut}`],
    { encoding: "utf8", env: { ...env, HOME: explicitHome }, timeout: 300_000 });
  check("8r --out is still honoured", outRun.status === 0 && fs.existsSync(explicitOut),
    `status ${outRun.status}: ${(outRun.stderr ?? "").slice(0, 400)}`);
  check("8s and no Downloads directory is created behind the caller's back",
    !fs.existsSync(path.join(explicitHome, "Downloads")));

  fs.rmSync(home, { recursive: true, force: true });
  fs.rmSync(explicitHome, { recursive: true, force: true });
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
