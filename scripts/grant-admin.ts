/**
 * Admin recovery CLI — promote a user to superadmin directly against the
 * database, for when nobody can reach the admin-gated Users page (e.g. the
 * install owner's account isn't admin, so the whole admin section — AI Models,
 * AI Tasks, Settings, Users — is hidden in the sidebar).
 *
 * The sidebar's admin group renders only for roles >= admin (see useRole.ts).
 * If you see "no admin section", your logged-in account is below admin; run
 * this to fix it.
 *
 * Usage:
 *   DATABASE_URL=... npx tsx scripts/grant-admin.ts --list
 *   DATABASE_URL=... npx tsx scripts/grant-admin.ts you@example.com
 *   DATABASE_URL=... npx tsx scripts/grant-admin.ts you@example.com --role admin
 */
import { db } from "../server/db";
import { sql } from "drizzle-orm";

const VALID = new Set(["viewer", "analyst", "content_developer", "admin", "superadmin"]);

async function main() {
  const args = process.argv.slice(2);
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set."); process.exit(2); }

  if (args.includes("--list") || args.length === 0) {
    const res: any = await db.execute(sql`SELECT email, role, created_at FROM users ORDER BY created_at ASC LIMIT 200`);
    const rows = res.rows ?? [];
    if (!rows.length) { console.log("No users found. Register the first account in the UI — it becomes superadmin automatically."); process.exit(0); }
    console.log("\nUsers (oldest first):");
    for (const r of rows) console.log(`  ${String(r.role ?? "(null)").padEnd(18)} ${r.email}`);
    console.log(`\nTo grant admin access:  npx tsx scripts/grant-admin.ts <email>`);
    process.exit(0);
  }

  const email = args[0];
  const roleFlagIdx = args.indexOf("--role");
  const role = roleFlagIdx >= 0 ? args[roleFlagIdx + 1] : "superadmin";
  if (!VALID.has(role)) { console.error(`Invalid role "${role}". One of: ${[...VALID].join(", ")}`); process.exit(2); }

  const found: any = await db.execute(sql`SELECT email, role FROM users WHERE lower(email) = lower(${email})`);
  if (!found.rows?.length) {
    console.error(`No user with email "${email}". Run with --list to see existing users.`);
    process.exit(1);
  }
  const before = found.rows[0].role;
  await db.execute(sql`UPDATE users SET role = ${role} WHERE lower(email) = lower(${email})`);
  console.log(`✅ ${email}: role ${before ?? "(null)"} → ${role}`);
  console.log(`Log out and back in (or refresh) — the admin section (AI Models, AI Tasks, Settings) will appear.`);
  process.exit(0);
}
main().catch((e) => { console.error("Failed:", e?.message ?? String(e)); process.exit(1); });
