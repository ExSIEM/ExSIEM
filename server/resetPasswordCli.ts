/**
 * exsiem-reset-password — reset one local account's password from the server.
 *
 * For an operator who can reach the sign-in page but cannot sign in: a
 * forgotten password, a lockout after too many attempts, no passkey, and no
 * other admin to reset it from Users. ExSIEM had no supported way back in; the
 * first customer to ask was told to edit the database by hand.
 *
 * Built into dist/exsiem-reset-password.js by `npm run build`. install.sh puts
 * a root-only `exsiem-reset-password` command in front of it (and exsiem-update
 * adds that command to servers installed before it existed); the Docker images
 * carry the same command. It reads DATABASE_URL from the environment, or from
 * the install's .env.
 *
 * It sets the password through the same rules as the app (validatePasswordStrength,
 * bcrypt at the app's cost), clears the failed-attempt counter and lockout,
 * signs that one account out everywhere, and writes a security audit event.
 * It changes nothing else: no role, no MFA, no other account, no restart —
 * log ingestion is not touched.
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import bcrypt from "bcrypt";
import pg from "pg";
import { validatePasswordStrength } from "./passwordPolicy";

/** server/localAuth.ts SALT_ROUNDS — tests/exsiem-reset-password.test.ts holds the two equal. */
export const RESET_SALT_ROUNDS = 12;

const USAGE = `exsiem-reset-password — reset one local ExSIEM account's password

  sudo exsiem-reset-password <email>        asks for the new password twice
  sudo exsiem-reset-password --list         lists local accounts and their state
  ... | sudo exsiem-reset-password <email> --password-stdin

Sets the new password, clears the failed-login counter and any lockout, and
signs that account out everywhere. Nothing else changes and nothing restarts:
log ingestion carries on. Docker: docker compose exec exsiem exsiem-reset-password <email>`;

class Refused extends Error {}

/** DATABASE_URL from the environment, else from the install's .env (dist/../.env). */
export function databaseUrl(env: NodeJS.ProcessEnv = process.env, here = dirname(fileURLToPath(import.meta.url))): string {
  if (env.DATABASE_URL) return env.DATABASE_URL;
  const dir = env.EXSIEM_INSTALL_DIR ? resolve(env.EXSIEM_INSTALL_DIR) : resolve(here, "..");
  const file = join(dir, ".env");
  if (existsSync(file)) {
    for (const line of readFileSync(file, "utf8").split(/\r?\n/).reverse()) {
      const m = /^\s*(?:export\s+)?DATABASE_URL\s*=\s*(.*)\s*$/.exec(line);
      if (m && m[1]) return m[1].replace(/^(['"])(.*)\1$/, "$2");
    }
  }
  throw new Refused(`DATABASE_URL is not set, and there is no DATABASE_URL in ${file}. Run this on the ExSIEM server (sudo), or set EXSIEM_INSTALL_DIR to the install directory.`);
}

/**
 * Keystrokes that arrived after the Enter that ended the previous prompt: a
 * pasted "password⏎password⏎" reaches us as one chunk, and the second line is
 * the answer to "Again:". Dropping it left that prompt waiting for ever.
 */
let typedAhead = "";

/** One line from a terminal without echoing it. */
function askHidden(prompt: string): Promise<string> {
  return new Promise((done, fail) => {
    const input = process.stdin;
    // No echo BEFORE the prompt appears: whatever is typed the moment it shows
    // must never reach the screen.
    input.setRawMode(true);
    process.stderr.write(prompt);
    let value = "";
    const stop = () => { input.setRawMode(false); input.pause(); input.off("data", onData); process.stderr.write("\n"); };
    /** True once this prompt is answered (or cancelled). */
    const consume = (chunk: string): boolean => {
      for (let i = 0; i < chunk.length; i++) {
        const ch = chunk[i];
        if (ch === "\r" || ch === "\n") {
          let rest = chunk.slice(i + 1);
          if (ch === "\r" && rest.startsWith("\n")) rest = rest.slice(1);
          typedAhead = rest;
          stop();
          done(value);
          return true;
        }
        if (ch === "\u0003") { // Ctrl-C
          typedAhead = "";
          stop();
          fail(new Refused("Cancelled; nothing was changed."));
          return true;
        }
        if (ch === "\u007f" || ch === "\b") value = value.slice(0, -1);
        else if (ch >= " ") value += ch;
      }
      return false;
    };
    const onData = (chunk: string) => { consume(chunk); };
    const ahead = typedAhead;
    typedAhead = "";
    if (consume(ahead)) return;
    input.setEncoding("utf8");
    input.on("data", onData);
    input.resume();
  });
}

async function readStdinLine(): Promise<string> {
  let all = "";
  for await (const chunk of process.stdin) all += chunk;
  return all.split(/\r?\n/)[0] ?? "";
}

async function newPassword(fromStdin: boolean): Promise<string> {
  if (fromStdin) return readStdinLine();
  if (!process.stdin.isTTY) throw new Refused("No terminal to ask for the password on. Pipe it in with --password-stdin.");
  const first = await askHidden("New password: ");
  const second = await askHidden("Again: ");
  if (first !== second) throw new Refused("The two entries differ; nothing was changed.");
  return first;
}

type Row = { id: string; email: string; role: string | null; is_active: boolean | null; mfa_enabled: boolean | null;
  tenant_id: string | null; first_name: string | null; last_name: string | null; has_password: boolean;
  locked_until: Date | null; login_attempts: number | null };

async function list(client: pg.Client) {
  const { rows } = await client.query<Row>(
    `SELECT email, role, is_active, mfa_enabled, locked_until, login_attempts, password_hash IS NOT NULL AS has_password
       FROM users ORDER BY created_at ASC NULLS LAST LIMIT 500`);
  if (!rows.length) { console.log("No accounts yet. The first account registered in the browser becomes the administrator."); return; }
  console.log(`${"EMAIL".padEnd(40)} ${"ROLE".padEnd(18)} STATE`);
  for (const r of rows) {
    const state = [
      r.is_active === false ? "deactivated" : "active",
      r.locked_until && new Date(r.locked_until) > new Date() ? "LOCKED" : "",
      r.has_password ? "" : "sso-only",
      r.mfa_enabled ? "mfa" : "",
    ].filter(Boolean).join(", ");
    console.log(`${String(r.email).padEnd(40)} ${String(r.role ?? "").padEnd(18)} ${state}`);
  }
}

async function reset(client: pg.Client, email: string, fromStdin: boolean) {
  const found = await client.query<Row>(
    `SELECT id, email, role, is_active, mfa_enabled, tenant_id, first_name, last_name,
            password_hash IS NOT NULL AS has_password
       FROM users WHERE lower(email) = lower($1)`, [email]);
  if (found.rows.length !== 1) throw new Refused(`No account with the email ${email}; nothing was changed. See the accounts with: exsiem-reset-password --list`);
  const user = found.rows[0];
  if (!user.has_password) {
    throw new Refused(`${user.email} signs in through single sign-on and has no ExSIEM password. Reset it in your identity provider; nothing was changed.`);
  }

  const password = await newPassword(fromStdin);
  const weak = validatePasswordStrength(password, { email: user.email, firstName: user.first_name, lastName: user.last_name });
  if (weak) throw new Refused(`${weak}. Nothing was changed.`);
  const hash = await bcrypt.hash(password, RESET_SALT_ROUNDS);

  await client.query("BEGIN");
  try {
    await client.query(
      `UPDATE users SET password_hash = $2, login_attempts = 0, locked_until = NULL, updated_at = now() WHERE id = $1`,
      [user.id, hash]);
    // Every session of this account, in both shapes localAuth's change-password revokes.
    const signedOut = await client.query(
      `DELETE FROM sessions
        WHERE sess->>'nativeUserId' = $1
           OR sess->'passport'->>'user' = $1
           OR sess->'passport'->'user'->>'id' = $1`, [user.id]);
    await client.query(
      `INSERT INTO security_audit_events (event_type, severity, source, description, details, user_id, tenant_id, user_agent, outcome)
       VALUES ('password_reset', 'high', 'authentication', $1, $2, $3, $4, 'exsiem-reset-password', 'success')`,
      [`Password reset from the server's command line for ${user.email}`,
        JSON.stringify({ email: user.email, via: "exsiem-reset-password", sessionsSignedOut: signedOut.rowCount ?? 0, osUser: process.env.SUDO_USER || process.env.USER || null }),
        user.id, user.tenant_id ?? ""]);
    await client.query("COMMIT");
    console.log(`Password reset for ${user.email} (${user.role ?? "no role"}). Lockout cleared; ${signedOut.rowCount ?? 0} session(s) signed out.`);
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    throw e;
  }

  if (user.is_active === false) console.log(`Note: ${user.email} is DEACTIVATED, so sign-in will still be refused. Find out who deactivated it before turning it back on.`);
  if (user.mfa_enabled) console.log(`Note: ${user.email} uses an authenticator app; sign-in asks for a code after the password.`);
  if (!["admin", "superadmin"].includes(String(user.role))) console.log(`Note: ${user.email} is not an administrator (role: ${user.role ?? "none"}).`);
  console.log("Sign in with the new password.");
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  if (!argv.length || argv.includes("-h") || argv.includes("--help")) { console.log(USAGE); return argv.length ? 0 : 2; }
  const fromStdin = argv.includes("--password-stdin");
  const rest = argv.filter((a) => a !== "--password-stdin");
  let client: pg.Client | undefined;
  try {
    client = new pg.Client({ connectionString: databaseUrl() });
    await client.connect();
    if (rest[0] === "--list") await list(client);
    else if (rest.length === 1 && !rest[0].startsWith("-")) await reset(client, rest[0], fromStdin);
    else { console.error(USAGE); return 2; }
    return 0;
  } catch (e: any) {
    if (e instanceof Refused) { console.error(e.message); return 1; }
    console.error(`Failed: ${e?.message ?? String(e)}. Nothing was changed.`);
    return 1;
  } finally {
    await client?.end().catch(() => {});
  }
}

// Run when executed (node dist/exsiem-reset-password.js, or tsx server/resetPasswordCli.ts), not when imported.
const entry = process.argv[1] ? resolve(process.argv[1]) : "";
if (entry === fileURLToPath(import.meta.url) || /exsiem-reset-password(\.js)?$/.test(entry)) {
  main().then(
    (code) => process.exit(code),
    (e: unknown) => { console.error(`Failed: ${e instanceof Error ? e.message : String(e)}`); process.exit(1); },
  );
}
