/**
 * Boot-time index maintenance runs on a pool with NO statement_timeout.
 *
 * The main pool sets statement_timeout=30s as a per-connection startup
 * parameter, so it applied to dbOptimize's CREATE INDEX CONCURRENTLY too. On
 * a security_logs table large enough for a GIN build to take longer than
 * 30 s, Postgres cancelled it and left an INVALID index; the next boot's
 * dropInvalidManagedIndexes() dropped it and the loop tried again. Every
 * restart paid a full table read per index, the planner never got the index,
 * and the write path maintained the invalid one in between. Any NEW index
 * added to the list could never land on an existing large installation.
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }
const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8").replace(/\/\/[^\n]*/g, "");

const db = read("server/db.ts");
const ddl = db.slice(db.indexOf("let ddlPool"), db.indexOf('ddlPool.on?.("error"'));
ok(ddl.length > 0, "db.ts defines a dedicated ddlPool");
ok((ddl.match(/statement_timeout: 0,/g) ?? []).length === 2, "ddl pool has statement_timeout: 0 on both driver branches");
ok((ddl.match(/lock_timeout: /g) ?? []).length === 2, "…and a lock_timeout so a build cannot queue behind a long transaction forever");
ok(/application_name: APP_NAME\("ddl"\)/.test(ddl), "ddl connections are identifiable in pg_stat_activity");
ok(/export \{[^}]*\bddlDb\b[^}]*\}/.test(db), "ddlDb is exported");

const opt = read("server/dbOptimize.ts");
ok(/import \{ ddlDb as db \} from "\.\/db";/.test(opt), "dbOptimize runs every statement on the ddl pool");
ok(!/import \{ db \} from "\.\/db";/.test(opt), "…and no longer imports the 30-second main pool");

console.log(`\n  DDL executor statement_timeout: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
