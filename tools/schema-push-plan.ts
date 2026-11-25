/**
 * What `drizzle-kit push` WOULD run against DATABASE_URL — printed, not run.
 *
 * `npm run db:migrate` hands the live database to drizzle-kit, which diffs it
 * against shared/schema.ts and executes the result. On a large estate the index
 * rebuild that follows a push takes an hour, and twice on the 2.1405.0 upgrade
 * the run ended on a statement drizzle-kit should never have issued (a composite
 * key read back in the wrong column order; a boot-created table's sequence). This
 * prints the same statement list in seconds, so an operator can read the plan
 * before committing to the hour, and a DROP nobody expects is seen before it runs.
 *
 * HOW, AND WHY THIS WAY. drizzle-kit has no dry run, and its programmatic
 * `pushSchema` (drizzle-kit/api) drops query parameters on the floor, so it fails
 * on any schema with a composite primary key ("there is no parameter $1"). But
 * `push --strict` prints every statement (--verbose) and then asks "No, abort /
 * Yes, execute" BEFORE running any of them — and with stdout piped there is no
 * terminal to answer in, so drizzle-kit throws its TTY error, having executed
 * nothing. That is the exact code path db:migrate takes, up to the point of
 * execution, with the same config and table filter. This refuses to report a plan
 * unless that abort (or "No changes detected") is in the output, so the one thing
 * it can never do is run a statement and call it a plan.
 *
 * Usage:
 *   cd <install dir> && npx tsx tools/schema-push-plan.ts            # DATABASE_URL from .env or the environment
 *   DATABASE_URL=postgres://… npx tsx tools/schema-push-plan.ts
 *
 * Exit 0 with the plan; exit 2 if the plan could not be computed.
 */
import { spawnSync } from "node:child_process";
import { readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

// .env, the way `node --env-file-if-exists=.env` reads it for db:migrate.
if (!process.env.DATABASE_URL && existsSync(join(ROOT, ".env"))) {
  for (const line of readFileSync(join(ROOT, ".env"), "utf8").split("\n")) {
    const m = line.match(/^\s*DATABASE_URL\s*=\s*(.*?)\s*$/);
    if (m) process.env.DATABASE_URL = m[1].replace(/^["']|["']$/g, "");
  }
}
if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL is not set and no .env declares it — nothing to plan against.");
  process.exit(2);
}

// stdout PIPED, never inherited: that is what denies drizzle-kit the terminal its
// confirmation prompt needs, and so what guarantees nothing executes.
const res = spawnSync("npx", ["drizzle-kit", "push", "--strict", "--verbose"], {
  cwd: ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 600_000,
  env: { ...process.env, FORCE_COLOR: "0", NO_COLOR: "1" },
});
const out = `${res.stdout ?? ""}\n${res.stderr ?? ""}`.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "");

if (res.error) {
  console.error(`could not launch drizzle-kit: ${res.error.message}`);
  process.exit(2);
}
if (/No changes detected/.test(out)) {
  console.log("drizzle-kit push would run NOTHING: the database matches shared/schema.ts.\n\nNothing was executed.");
  process.exit(0);
}
const aborted = /Interactive prompts require a TTY|All changes were aborted/.test(out);
const header = out.indexOf("You are about to execute current statements:");
if (!aborted || header < 0) {
  console.error("could not compute the plan: drizzle-kit neither listed its statements nor stopped at its confirmation prompt. Its output:\n");
  console.error(out.slice(-3000));
  process.exit(2);
}
const statements = out.slice(header).split("\n").slice(1)
  .map((l) => l.trim())
  .filter((l) => /^(ALTER|CREATE|DROP|TRUNCATE|INSERT|UPDATE|DELETE|COMMENT|GRANT|REVOKE)\b/i.test(l));
console.log(`drizzle-kit push would run ${statements.length} statement(s), in this order:\n`);
for (const s of statements) {
  // DROP INDEX is listed by drizzle-kit and NOT run: db:migrate keeps an index
  // that exists (tools/lib/drizzle-kit-readback.cjs). Shown, marked as kept.
  const flag = /^DROP INDEX\b/i.test(s) ? "  -- " : /^DROP (TABLE|SEQUENCE|SCHEMA)|DROP CONSTRAINT|DROP COLUMN|TRUNCATE/i.test(s) ? "  !! " : "     ";
  console.log(flag + s);
}
console.log("\n  -- marks a DROP INDEX: drizzle-kit lists it, db:migrate does not run it — the index stays, and a CREATE INDEX for one");
console.log("     that is already there runs only if its definition changed. So no existing index is rebuilt by this plan.");
console.log("  !! marks a statement that removes something;");
console.log("     a DROP CONSTRAINT on a primary key, a DROP SEQUENCE, a DROP TABLE or a DROP COLUMN is not, and the first two stop the push.");
if (/Found data-loss statements/.test(out)) {
  const i = out.indexOf("Found data-loss statements:");
  console.log("\ndrizzle-kit would ask for confirmation first — these are the data-loss statements it flags:\n" + out.slice(i).split("\n").slice(1, 12).join("\n"));
}
console.log("\nNothing was executed.");
