/**
 * Uninstall: PM2-managed installs are actually torn down.
 *
 * Older ExSIEM versions ran the app under PM2 (`pm2 startup` + `pm2 save`).
 * The uninstaller stopped the systemd unit and killed node processes by
 * pattern, and PM2's daemon resurrected the process after every kill and on
 * every reboot — "the uninstaller doesn't uninstall anything" (PR #241).
 *
 * This gate reads uninstall.sh as ground truth and pins three properties:
 *   1. a `stop_pm2` function exists and deletes the app from PM2, overwrites
 *      the saved dump, removes PM2's own boot unit and daemon-reloads;
 *   2. `stop_services` calls it BEFORE `kill_exsiem_processes` — the order is
 *      the fix: kill first and PM2 restarts the process before the next line;
 *   3. `verify_removal` checks for a surviving PM2 startup unit, so a partial
 *      teardown is reported rather than declared clean.
 *
 * Red-proof: delete the `stop_pm2` call from stop_services (2 fails), or move
 * it below kill_exsiem_processes (1 fail).
 */
import fs from "node:fs";
import path from "node:path";

const src = fs.readFileSync(path.resolve(process.cwd(), "uninstall.sh"), "utf8");
let pass = 0, fail = 0;
function check(name: string, ok: boolean, detail = "") {
  if (ok) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.log(`  ✗ FAIL: ${name}${detail ? ` (${detail})` : ""}`); }
}
function body(fn: string): string {
  const m = src.match(new RegExp(`^${fn}\\(\\) \\{\\n([\\s\\S]*?)^\\}`, "m"));
  return m ? m[1] : "";
}

console.log("── 1. stop_pm2 exists and does the four things that stop resurrection ──");
const pm2 = body("stop_pm2");
check("stop_pm2() is defined", pm2.length > 0);
check("it deletes the app from PM2", /pm2 delete/.test(pm2));
check("it overwrites the saved dump so nothing is restored", /pm2 save --force/.test(pm2));
check("it removes PM2's own boot unit", /pm2 unstartup/.test(pm2) && /pm2-root/.test(pm2));
check("it stops the per-user PM2 daemon", /pm2 kill/.test(pm2));
check("it reloads systemd after removing the unit", /daemon-reload/.test(pm2));
check("it is a no-op when pm2 is not installed", /command -v pm2 .*\|\| return 0/.test(pm2));

console.log("── 2. stop_services tears PM2 down BEFORE killing processes ──");
const svc = body("stop_services");
const callAt = svc.indexOf("stop_pm2");
const killAt = svc.indexOf("kill_exsiem_processes");
check("stop_services calls stop_pm2", callAt >= 0);
check("…before kill_exsiem_processes (PM2 would otherwise restart what the kill removed)",
  callAt >= 0 && killAt >= 0 && callAt < killAt, `stop_pm2@${callAt} kill@${killAt}`);

console.log("── 3. verify_removal reports a surviving PM2 startup unit ──");
const verify = body("verify_removal");
check("verify_removal checks for pm2-root.service / pm2-<user>.service",
  /check_removed "PM2 startup unit"/.test(verify) && /pm2-root\.service/.test(verify) && /pm2-\$\{SERVICE_USER\}\.service/.test(verify));

console.log(`\n═══════════════════════════════════════════════════\n  Uninstall PM2 teardown gate: ${pass} passed, ${fail} failed\n═══════════════════════════════════════════════════`);
if (fail > 0) { console.log("❌ A PM2-managed install survives the uninstaller."); process.exit(1); }
console.log("✅ PM2-managed installs are torn down before the kill, and a survivor is reported.");
