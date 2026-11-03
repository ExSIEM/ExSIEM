import { Express, Request, Response } from 'express';
import { validatePasswordStrength } from "./passwordPolicy";
import { createChildLogger } from "./logger";
import { claimOnce } from "./authReplayGuard";
const authLog = createChildLogger("local-auth");
import bcrypt from 'bcrypt';
import * as OTPAuth from 'otpauth';
import { createHash, timingSafeEqual, randomBytes } from 'crypto';
import { storage } from './storage';
import { db } from './db';
import { users, tenants, DEFAULT_TENANT_ID, systemSettings } from '../shared/schema';
import { eq, ne, count, sql } from 'drizzle-orm';

/**
 * Remove ONE backup code from the user's array only if it is still there, in a
 * single statement, and report whether this call was the one that removed it.
 * Two concurrent callers with the same code: exactly one gets true.
 */
export async function consumeBackupCode(userId: string, storedValue: string): Promise<boolean> {
  const res = await db.execute(sql`
    UPDATE users
       SET backup_codes = array_remove(backup_codes, ${storedValue})
     WHERE id = ${userId}
       AND ${storedValue} = ANY(backup_codes)
    RETURNING id`);
  return ((res as any).rowCount ?? (res as any).rows?.length ?? 0) > 0;
}

/**
 * The STORED value matching a presented backup code, or null. Same matcher
 * mfa-login-verify applies inline: sha256-hashed codes (64 hex chars) and the
 * legacy plaintext rows, both compared timing-safe. Shared with the in-session
 * step-up endpoint so the two paths cannot drift in what they accept; the
 * caller then claims the returned value through consumeBackupCode.
 */
export function findMatchingBackupCode(backupCodes: unknown, presented: string): string | null {
  const codes: string[] = Array.isArray(backupCodes) ? backupCodes.filter((c): c is string => typeof c === "string") : [];
  const trimmed = presented.trim();
  if (!trimmed) return null;
  const hashed = createHash('sha256').update(trimmed).digest('hex');
  for (const stored of codes) {
    try {
      if (stored.length === 64) {
        const a = Buffer.from(stored), b = Buffer.from(hashed);
        if (a.length === b.length && timingSafeEqual(a, b)) return stored;
        continue;
      }
      const a = Buffer.from(stored), t = Buffer.from(trimmed.padEnd(stored.length).slice(0, stored.length));
      if (stored.length === trimmed.length && timingSafeEqual(a, t)) return stored;
    } catch { /* malformed stored value: not a match */ }
  }
  return null;
}
import { authLimiter as authRateLimiter, decryptMfaSecret, encryptField, isEncrypted } from './security';
import { seedOutOfBoxRules } from './outOfBoxRules';
import { seedOutOfBoxPlaybooks } from './outOfBoxPlaybooks';
import { seedDefaultRoles } from './seedDefaultRoles';
import { seedDefaultPolicies as seedRetentionAndStorageDefaults } from './seedDefaultPolicies';
import { scheduleRegistrationPing } from './registrationPing';

// Record a freshly-established NATIVE session in the session-audit table and apply the
// tenant's max-concurrent-sessions cap — the same treatment the OIDC callback gets via
// recordSessionCreation. Without this, native logins (the default when OIDC is off)
// created no session_audit row, so they were invisible in the admin active-sessions
// list, un-revocable via the bulk-revoke endpoint, and exempt from the max-concurrent
// cap. Dynamic import avoids the auth.ts <-> localAuth.ts import cycle; best-effort so a
// bookkeeping failure never breaks a login.
/**
 * Record a login attempt in `login_events`.
 *
 * Every branch of /api/auth/login already wrote a `security_audit_events` row,
 * but NOTHING outside the demo seeder ever wrote `login_events` — the
 * purpose-built table the Security Dashboard's "Login Successes (24h)",
 * "Login Failures (24h)" and "Suspicious Logins" panels read. On a real
 * install those three panels therefore sat at 0 / 0 / empty forever, no matter
 * how many people signed in: measured on a running node with twelve live
 * sessions, `SELECT COUNT(*) FROM login_events` returned 0.
 *
 * The two tables are not redundant. security_audit_events is a generic audit
 * stream keyed by eventType string; login_events carries the fields that make
 * authentication analysable — a `success` boolean, a failure REASON, the auth
 * method, and the suspicious flags — which is what the panels and any
 * credential-stuffing analysis need.
 *
 * Fire-and-forget with a catch, exactly like the audit-event writes it sits
 * beside: an analytics row must never add latency to, or fail, a login.
 *
 * NOTE on `suspicious`: deliberately left unset here. Nothing in the product
 * computes impossible-travel / new-device for a live login yet — only the demo
 * seeder invents those flags. Writing a hardcoded `false` is honest; inventing
 * a value to light the panel up would not be.
 */
function recordLoginEvent(fields: {
  userId?: string;
  tenantId?: string;
  email: string;
  ip: string;
  userAgent: string;
  success: boolean;
  failureReason?: string;
}): void {
  storage.createLoginEvent({
    userId: fields.userId ?? null,
    // Left NULL for an unknown email, on the same reasoning as the audit-event
    // write below it: there is no tenant to attribute the attempt to, and
    // inferring one files another tenant's history with an event that is not
    // theirs. Such rows need a global/admin-scoped reader to surface.
    tenantId: fields.tenantId || null,
    email: fields.email,
    ipAddress: fields.ip,
    userAgent: fields.userAgent,
    success: fields.success,
    failureReason: fields.failureReason ?? null,
    authMethod: 'password',
  } as any).catch((err: any) =>
    authLog.error(`Failed to record login event: ${err?.message ?? String(err)}`));
}

async function recordNativeSession(req: Request, user: any): Promise<void> {
  try {
    const { recordSessionCreation } = await import('./auth');
    await recordSessionCreation(req.sessionID, user.id, (user as any).tenantId || "", req);
  } catch (e: any) {
    authLog.warn(`recordSessionCreation (native) failed: ${e?.message ?? String(e)}`);
  }
}

const SALT_ROUNDS = 12;

// TOTP replay prevention: track used codes for 90 seconds (3 × 30s windows).
// Key: `${userId}:${code}`, value: expiry timestamp.
// Without this, a valid code can be replayed for the entire valid window (~90s).
const TOTP_REPLAY_TTL_MS = 90_000;

/**
 * Atomically consume a TOTP code. Returns true when the code was ALREADY used inside its
 * validity window (a replay → reject), false when this is its first use.
 *
 * Backed by the shared store (authReplayGuard), not a per-process Map: ExSIEM runs
 * multi-worker/multi-node, so the old in-memory cache let a captured code be replayed
 * against a different worker within its ~90s window — the single-use guarantee held per
 * process, not per fleet. The claim also merges the previous check-then-mark pair, which
 * was itself a TOCTOU (two concurrent requests with the same code both passed the check
 * before either marked it).
 *
 * Call this ONLY for a code that already validated (delta !== null); claiming consumes it.
 */
export async function claimTotpCode(userId: string, code: string): Promise<boolean> {
  const first = await claimOnce(`totp:${userId}:${code}`, TOTP_REPLAY_TTL_MS);
  return !first;
}

// Pre-computed dummy hash used to run bcrypt.compare() even when user not found,
// preventing timing-based email enumeration attacks. Derived at module load
// so the cost factor always matches SALT_ROUNDS — a hardcoded literal at a
// different cost would re-introduce the timing leak the moment someone bumps
// SALT_ROUNDS. The plaintext is random so no real account could ever match it.
const DUMMY_HASH = bcrypt.hashSync(
  `dummy-` + Math.random().toString(36) + Date.now().toString(36),
  SALT_ROUNDS
);

// Is the request originating from a "trusted" network where claiming the first
// admin account is safe (no internet attacker can race)? Loopback, link-local,
// RFC1918 private ranges, and RFC4193 IPv6 unique-local addresses qualify.
// Express's req.ip honors 'trust proxy' so this correctly reflects the real
// client IP behind a reverse proxy that sets X-Forwarded-For.
function isLocalOrPrivateIp(ip: string | undefined | null): boolean {
  if (!ip) return false;
  // Strip IPv6-mapped IPv4 prefix (::ffff:192.0.2.1 → 192.0.2.1)
  const a = ip.replace(/^::ffff:/i, '');
  if (a === '127.0.0.1' || a === '::1' || a === '0.0.0.0' || a === 'localhost') return true;
  // IPv4 RFC1918 + link-local
  if (/^10\./.test(a)) return true;
  if (/^192\.168\./.test(a)) return true;
  if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(a)) return true;
  if (/^169\.254\./.test(a)) return true;
  // IPv6 unique-local (fc00::/7) + link-local (fe80::/10)
  if (/^f[cd][0-9a-f]{2}:/i.test(a)) return true;
  if (/^fe[89ab][0-9a-f]:/i.test(a)) return true;
  return false;
}

// A single-use bootstrap token the first-admin registration must present, on
// top of the network-locality check above (MEDIUM #10, 2.1366.0 external
// review). Locality alone trusts the ENTIRE private address space — on a
// shared corporate LAN, a cloud VPC, or any network where the install's
// operator is not the only party with a private IP, anyone else on that
// network can race the real operator for the first (superadmin) account.
// The token closes that gap: it is printed ONLY to the server's own console
// output at first boot, so claiming the account additionally requires
// whoever registers to have read access to that console — the legitimate
// operator, not just anyone sharing its subnet. Stored as a bcrypt hash in
// system_settings (the same key/value table licenseService.ts uses for the
// activated license key); the plaintext never touches the DB or any HTTP
// response. Network locality is kept as a first, independent gate — this is
// additive, not a replacement.
const BOOTSTRAP_TOKEN_SETTINGS_KEY = 'first_admin_bootstrap_token_hash';
let bootstrapTokenEnsured = false;

/**
 * Generate the bootstrap token once per fresh install and print it — lazy,
 * so an already-registered deployment never does this work again. Safe to
 * call on every setup-status/register request: the in-process flag and the
 * DB row's presence both short-circuit it, and a racing second worker's
 * insert is a no-op via onConflictDoNothing.
 */
async function ensureBootstrapToken(): Promise<void> {
  if (bootstrapTokenEnsured) return;
  try {
    const [existing] = await db.select().from(systemSettings)
      .where(eq(systemSettings.key, BOOTSTRAP_TOKEN_SETTINGS_KEY)).limit(1);
    if (existing?.value) { bootstrapTokenEnsured = true; return; }

    const token = randomBytes(24).toString('base64url'); // ~32 chars, URL/console-safe
    const tokenHash = await bcrypt.hash(token, SALT_ROUNDS);
    await db.insert(systemSettings)
      .values({ key: BOOTSTRAP_TOKEN_SETTINGS_KEY, value: tokenHash, updatedAt: new Date() })
      .onConflictDoNothing({ target: systemSettings.key });

    // Only the worker whose insert actually won the race ever saw the
    // plaintext — confirm that's us before printing it, so the token isn't
    // logged (and so implied as "the" token) by every worker that merely
    // attempted this at the same moment.
    const [confirmed] = await db.select().from(systemSettings)
      .where(eq(systemSettings.key, BOOTSTRAP_TOKEN_SETTINGS_KEY)).limit(1);
    if (confirmed?.value === tokenHash) {
      // Deliberately console.warn, NOT authLog: this banner must reach the
      // operator's actual terminal/journalctl/docker-logs output on every
      // boot mode, independent of LOG_LEVEL or NODE_ENV=production (which
      // disables the structured logger's own non-error console transport —
      // a message logged through authLog.warn here would land only in the
      // JSON application log file, never in the console a fresh install is
      // actually watched from). console.warn always writes to stderr, which
      // every supported way of running this server (a foreground terminal,
      // `docker logs`, journald under systemd) captures alongside stdout.
      console.warn(
        `\n${'='.repeat(72)}\n` +
        `FIRST-ADMIN BOOTSTRAP TOKEN (required to register the first account):\n\n` +
        `    ${token}\n\n` +
        `Enter this token on the registration page at /register, along with\n` +
        `the admin account details. It is single-use and consumed once the\n` +
        `first account is created.\n` +
        `${'='.repeat(72)}\n`
      );
      // The structured, non-secret half: an auditable record that a token
      // was issued, without the plaintext ever reaching a log FILE.
      authLog.info('First-admin bootstrap token generated and printed to console (not logged)');
    }
    bootstrapTokenEnsured = true;
  } catch (err: any) {
    authLog.error(`Failed to establish the first-admin bootstrap token: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

/** Compare a submitted bootstrap token against the stored hash. Never throws. */
async function verifyBootstrapToken(submitted: unknown): Promise<boolean> {
  if (typeof submitted !== 'string' || !submitted) return false;
  try {
    const [row] = await db.select().from(systemSettings)
      .where(eq(systemSettings.key, BOOTSTRAP_TOKEN_SETTINGS_KEY)).limit(1);
    if (!row?.value) return false;
    return await bcrypt.compare(submitted, row.value);
  } catch {
    return false;
  }
}

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, SALT_ROUNDS);
}

export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return bcrypt.compare(password, hash);
}

export async function isFirstInstall(): Promise<boolean> {
  try {
    // Exclude the seeded internal "system" actor (server/index.ts seeds a
    // users row id='system' on every boot so engine-generated offenses have a
    // valid createdBy FK). Counting it made a FRESH install report 1 user, so
    // isFirstInstall()→false and /api/auth/register was permanently "closed" —
    // the admin could never self-register. The register tx below applies the
    // same exclusion (both sites must match or the tx re-closes).
    const [result] = await db.select({ total: count() }).from(users).where(ne(users.id, 'system'));
    return Number(result?.total || 0) === 0;
  } catch (err: any) {
    // Do NOT answer `false` here. `false` means "an admin already exists", and
    // the login page shows the registration form ONLY when this is true — so a
    // swallowed error presented a fresh install with a sign-in form it could
    // never satisfy, and no message anywhere saying why. Reported from the
    // field as "I have yet to even be able to get to the page to enter my
    // first login" on a clean install.
    //
    // A failure to READ the users table (missing table, migrations not applied,
    // database unreachable) is not evidence about how many users exist. Say so,
    // loudly, and let the caller surface it.
    authLog.error(
      `isFirstInstall() could not read the users table: ${err?.message ?? String(err)}. ` +
      `Registration state is UNKNOWN — check that migrations ran and the database is reachable.`,
      { stack: err?.stack },
    );
    throw err;
  }
}

export function setupLocalAuth(app: Express) {
  app.get(['/api/auth/setup-status', '/api/setup/status'], async (req: Request, res: Response) => {
    try {
      // Don't leak install state to public scanners. The setup wizard runs from
      // a browser on the operator's machine and is reachable over the local
      // network or the loopback; that's where this is useful. Public callers
      // get a constant response so they can't tell unregistered installs apart.
      const clientIp = req.ip || (req.socket?.remoteAddress) || '';
      if (!isLocalOrPrivateIp(clientIp) && process.env.EXSIEM_ALLOW_REMOTE_REGISTRATION !== 'true') {
        return res.json({ firstInstall: false });
      }
      const firstInstall = await isFirstInstall();
      // Establish (and log) the bootstrap token the FIRST time anyone who
      // passed the locality check reaches this far — i.e. roughly when the
      // registration page is actually about to be shown. A no-op once a
      // token already exists for this install.
      if (firstInstall) await ensureBootstrapToken();
      res.json({ firstInstall });
    } catch (error: any) {
      authLog.error(
        `GET /api/auth/setup-status failed: ${error?.message ?? String(error)}. ` +
        `The sign-in page cannot offer first-admin registration until this succeeds — ` +
        `verify the database is reachable and migrations have been applied.`,
        { stack: error?.stack },
      );
      res.status(500).json({ message: 'Failed to check setup status', setupStateUnknown: true });
    }
  });

  app.post('/api/auth/register', authRateLimiter, async (req: Request, res: Response) => {
    try {
      const { email, password, firstName, lastName, companyName, bootstrapToken } = req.body;
      if (!email || !password) {
        return res.status(400).json({ message: 'Email and password are required' });
      }
      const pwErr = validatePasswordStrength(password, { email, firstName, lastName });
      if (pwErr) {
        return res.status(400).json({ message: pwErr });
      }

      // Closed once a first account exists, regardless of locality or token —
      // checked up front so neither the locality nor the token message below
      // is ever shown for a reason that isn't actually why the request will
      // fail (the transaction's own recount-under-advisory-lock a few lines
      // down remains the race-safe, authoritative check; this is a cheap,
      // friendlier pre-check).
      if (!(await isFirstInstall())) {
        return res.status(403).json({ message: 'Registration is closed' });
      }

      // First-install admin-claim hardening: an unauthenticated /api/auth/register
      // grants the FIRST account superadmin. On internet-exposed installs this lets a
      // scanner race the operator and own the SIEM. Require the request to come
      // from a trusted network (loopback / RFC1918 / unique-local) unless the
      // operator explicitly opts in via EXSIEM_ALLOW_REMOTE_REGISTRATION=true.
      const clientIp = req.ip || (req.socket?.remoteAddress) || '';
      const allowRemote = process.env.EXSIEM_ALLOW_REMOTE_REGISTRATION === 'true';
      if (!allowRemote && !isLocalOrPrivateIp(clientIp)) {
        authLog.warn(`First-admin registration blocked from public IP ${clientIp}`);
        return res.status(403).json({
          message: 'Initial admin registration must be performed from the local network. Set EXSIEM_ALLOW_REMOTE_REGISTRATION=true to override (not recommended).',
        });
      }

      // Second, independent layer on top of network locality (MEDIUM #10,
      // 2.1366.0 review): locality alone trusts the ENTIRE private address
      // space, which on a shared LAN/VPC is more than just the operator.
      // ensureBootstrapToken() (called from GET /api/auth/setup-status, which
      // the sign-in page always hits before showing this form) prints the
      // real token to the server's own console/log — proving the submitter
      // has access to that output, not merely to the same subnet.
      await ensureBootstrapToken();
      if (!(await verifyBootstrapToken(bootstrapToken))) {
        authLog.warn(`First-admin registration rejected: invalid or missing bootstrap token (ip=${clientIp})`);
        return res.status(403).json({
          message: 'A valid bootstrap token is required. Check the server console/log output at startup for "FIRST-ADMIN BOOTSTRAP TOKEN".',
        });
      }

      const passwordHash = await hashPassword(password);
      const userId = crypto.randomUUID();

      // Acquire a PostgreSQL advisory lock so that two concurrent first-install
      // requests cannot both pass the "no users yet" check and both become admins.
      let user: any;
      await db.transaction(async (tx: typeof db) => {
        await tx.execute(sql`SELECT pg_advisory_xact_lock(7389274910)`);
        // Same exclusion as isFirstInstall() — the seeded 'system' actor must not
        // count as a real user, or a fresh install can never register its admin.
        const [result] = await tx.select({ total: count() }).from(users).where(ne(users.id, 'system'));
        if (Number(result?.total || 0) !== 0) {
          throw Object.assign(new Error('Registration is closed'), { code: 'CLOSED' });
        }
        // Single-use: the token that gated entry to this transaction is
        // consumed the moment the first account is actually about to be
        // created, in the SAME transaction as that creation, so a token leak
        // after this point (e.g. via log aggregation) cannot register a
        // second, different "first" admin — not that it could anyway, since
        // the recount above already closes registration for good.
        await tx.delete(systemSettings).where(eq(systemSettings.key, BOOTSTRAP_TOKEN_SETTINGS_KEY));
        user = await storage.upsertUser({
          id: userId,
          email,
          firstName: firstName || null,
          lastName: lastName || null,
          companyName: companyName || null,
          passwordHash,
          // The bootstrap operator joins the shared "default" tenant — the same
          // tenant the demo seed and ungated data land in — so user management,
          // dashboards and ingested data are all consistently visible. (Their
          // superadmin role still grants cross-tenant access via the switcher.)
          tenantId: DEFAULT_TENANT_ID,
          // The bootstrap account is a superadmin (cross-tenant operator), not a
          // tenant-scoped admin. This makes the MSSP workflow work out of the box:
          // tenants the operator creates are visible in /api/tenants and they can
          // assign users to any tenant. Registration is already locked to a
          // trusted local-network operator (see hardening check above), so the
          // first account is the legitimate owner of the install. superadmin is a
          // strict superset of admin (see rbac.ts roleAtLeast), so no admin
          // capability is lost.
          role: 'superadmin',
        } as any);
      });
      if (!user) throw new Error('User creation failed');

      // Regenerate the session id before elevating to the authenticated
      // (superadmin) session, so a pre-auth session cookie planted in the
      // operator's browser can't be fixated onto the new privileged session.
      // Matches the native-login / MFA-verify / OIDC / SAML paths, which all
      // regenerate on the privilege transition; register was the lone gap.
      await new Promise<void>((resolve, reject) =>
        req.session.regenerate((err) => (err ? reject(err) : resolve())));
      (req.session as any).nativeUserId = user.id;
      // Stamped like every other native mint: the legacy clause in
      // sessionAssurance.ts treats an UNSTAMPED native session as pre-dating
      // the stamp and lets an enrolled user through on enrolment alone. A
      // register session presented a password and nothing else.
      (req.session as any).loginMethod = "password";
      (req.session as any).loginAt = Date.now();
      await new Promise<void>((resolve) => req.session.save(() => resolve()));
      await recordNativeSession(req, user);

      // Seed default RBAC roles, out-of-box correlation rules, and SOAR
      // playbooks for the new tenant. Without the role seed, /api/roles returns
      // [] on a fresh install (the demo roles are only created by the full
      // integration seeder). user.tenantId === user.id for the bootstrap admin.
      seedDefaultRoles((user as any).tenantId || user.id).catch((e: any) => authLog.warn(`Role seeding skipped: ${e?.message ?? String(e)}`));
      seedOutOfBoxRules()
        .then(() => import("./realtimePipeline").then((m) => m.refreshRulesIfChanged()).catch(() => undefined))
        .catch((e: any) => authLog.warn(`Rule seeding skipped: ${e?.message ?? String(e)}`));
      seedOutOfBoxPlaybooks().catch((e: any) => authLog.warn(`Playbook seeding skipped: ${e?.message ?? String(e)}`));
      // Default retention policy + per-tenant storage config, so the Retention
      // and Storage pages show real governing rows on first login instead of
      // looking unconfigured (startup also seeds these; registration creates
      // the first tenant AFTER startup ran, so it must seed again here).
      seedRetentionAndStorageDefaults((user as any).tenantId || user.id).catch((e: any) => authLog.warn(`Retention/storage default seeding skipped: ${e?.message ?? String(e)}`));

      // Non-blocking phone-home: records the registration in the DB and POSTs to
      // EXSIEM_REGISTRATION_URL (if configured). No-ops when EXSIEM_OFFLINE=true.
      scheduleRegistrationPing({ email, firstName, lastName, companyName }).catch(() => {});

      res.json({
        success: true,
        user: { id: user.id, email: user.email, role: (user as any).role || 'admin' },
      });
    } catch (error: any) {
      if (error?.code === 'CLOSED') {
        return res.status(403).json({ message: 'Registration is closed. Contact your administrator.' });
      }
      authLog.error(`Registration error: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
      res.status(500).json({ message: 'Registration failed' });
    }
  });

  app.post('/api/auth/login', authRateLimiter, async (req: Request, res: Response) => {
    try {
      const { email, password } = req.body;
      if (!email || !password) {
        return res.status(400).json({ message: 'Email and password are required' });
      }

      const ip = req.ip || 'unknown';
      const userAgent = req.get('User-Agent') || 'unknown';

      const [user] = await db.select().from(users).where(eq(users.email, email)).limit(1);
      if (!user) {
        await bcrypt.compare(password, DUMMY_HASH); // constant-time: prevent email enumeration
        // The ONLY security-audit event written without a tenantId, and
        // deliberately so: the email matched no user, so there is no tenant to
        // attribute this to. Do not "fix" this by adding one — a default or
        // inferred tenant would file another tenant's audit trail with a failure
        // that has nothing to do with them, which is worse than the gap.
        //
        // Consequence worth knowing: storage.getSecurityAuditEvents filters with
        // eq(tenantId, …), which excludes NULL, so these rows are not visible in
        // any tenant-scoped audit view. Failed logins against unknown addresses —
        // a credential-stuffing signal — therefore need a global/admin-scoped
        // reader to surface. Widening the tenant filter to include NULL is NOT
        // the answer: in an MSSP deployment that shows every tenant an event
        // belonging to none of them.
        storage.createSecurityAuditEvent({ eventType: 'login_failure', severity: 'high', source: 'authentication', description: `Failed login attempt for unknown email: ${email}`, details: { email, ip }, ipAddress: ip, userAgent, outcome: 'failure' }).catch((err: any) => authLog.error(`Failed to record login_failure audit event: ${err?.message ?? String(err)}`));
        recordLoginEvent({ email, ip, userAgent, success: false, failureReason: 'unknown_user' });
        return res.status(401).json({ message: 'Invalid email or password' });
      }

      const passwordHash = (user as any).passwordHash;
      if (!passwordHash) {
        // Return the same generic error as unknown-email / wrong-password so a
        // caller can't enumerate which addresses are SSO-only accounts. Run a
        // dummy bcrypt compare to keep timing uniform with the real path.
        recordLoginEvent({ userId: user.id, tenantId: (user as any).tenantId, email, ip, userAgent, success: false, failureReason: 'no_local_password' });
        await bcrypt.compare(password, DUMMY_HASH);
        return res.status(401).json({ message: 'Invalid email or password' });
      }

      // Enforce an active account lockout BEFORE verifying the password, returning
      // the SAME generic 401 as a wrong password (with a timing-equalizing bcrypt)
      // whether or not the submitted password is correct. This keeps TWO oracles
      // closed at once:
      //   1) Account enumeration — a no-password attacker still sees only the generic
      //      401 with uniform timing. (The old pre-verify check that skipped bcrypt
      //      and returned a distinct "Account locked" is what leaked existence; a
      //      later fix moved it AFTER verify, which closed enumeration but reopened #2.)
      //   2) Password-confirmation + brute-force throttle — because a locked account
      //      never runs the REAL verify and never returns a distinct message, a
      //      correct guess against a locked account is indistinguishable from a wrong
      //      one. An attacker rotating IPs (beating the per-IP authLimiter) can
      //      therefore neither confirm a guessed password during the lock window nor
      //      keep guessing for free — the lockout is the cross-IP backstop the per-IP
      //      limiter can't provide, matching change-password / mfa-login-verify.
      // Guesses during a lock are deliberately NOT counted (no registerAuthFailure)
      // so a botnet can't extend a victim's lock indefinitely (self-inflicted DoS).
      if (user.lockedUntil && new Date() < user.lockedUntil) {
        await bcrypt.compare(password, DUMMY_HASH); // constant-time: match the verify path
        storage.createSecurityAuditEvent({ eventType: 'login_failure', severity: 'high', source: 'authentication', description: `Login attempt for locked account: ${email}`, details: { userId: user.id, email, ip }, userId: user.id, tenantId: (user as any).tenantId || "", ipAddress: ip, userAgent, outcome: 'failure' }).catch((err: any) => authLog.error(`Failed to record login_failure audit event: ${err?.message ?? String(err)}`));
        recordLoginEvent({ userId: user.id, tenantId: (user as any).tenantId, email, ip, userAgent, success: false, failureReason: 'account_locked' });
        return res.status(401).json({ message: 'Invalid email or password' });
      }

      const valid = await verifyPassword(password, passwordHash);
      if (!valid) {
        // Atomic increment + conditional lock (see storage.registerAuthFailure): a
        // read-modify-write here races a concurrent burst so the lockout never trips.
        const { loginAttempts: attempts } = await storage.registerAuthFailure(user.id);
        storage.createSecurityAuditEvent({ eventType: 'login_failure', severity: 'high', source: 'authentication', description: `Failed login attempt for ${email}: invalid password (attempt ${attempts})`, details: { userId: user.id, email, ip, attempts }, userId: user.id, tenantId: (user as any).tenantId || "", ipAddress: ip, userAgent, outcome: 'failure' }).catch((err: any) => authLog.error(`Failed to record login_failure audit event: ${err?.message ?? String(err)}`));
        recordLoginEvent({ userId: user.id, tenantId: (user as any).tenantId, email, ip, userAgent, success: false, failureReason: 'bad_password' });
        return res.status(401).json({ message: 'Invalid email or password' });
      }

      // Deactivated gate stays AFTER verifyPassword so its distinct 403 only ever
      // reaches a caller who already proved the password (no deactivated-account
      // enumeration for a no-password attacker). A correct password never logs a
      // deactivated account in. Fail closed on an explicit `false` only — a
      // null/undefined (pre-migration row) stays enabled so a partially-migrated DB
      // can't lock everyone out.
      if ((user as any).isActive === false) {
        storage.createSecurityAuditEvent({ eventType: 'login_failure', severity: 'high', source: 'authentication', description: `Login attempt for deactivated account: ${email}`, details: { userId: user.id, email, ip }, userId: user.id, tenantId: (user as any).tenantId || "", ipAddress: ip, userAgent, outcome: 'failure' }).catch((err: any) => authLog.error(`Failed to record login_failure audit event: ${err?.message ?? String(err)}`));
        recordLoginEvent({ userId: user.id, tenantId: (user as any).tenantId, email, ip, userAgent, success: false, failureReason: 'account_deactivated' });
        return res.status(403).json({ message: 'Account is deactivated. Contact your administrator.' });
      }

      // Do NOT reset loginAttempts here: when MFA is still owed, authentication
      // is incomplete, and the MFA step shares this counter to enforce lockout
      // (registerMfaFailure). Zeroing it on every correct password submission let
      // an attacker holding a phished password reset the MFA-failure counter each
      // cycle and brute-force the TOTP without ever tripping the lockout. Reset
      // only on FULL success — the no-MFA path below and the MFA-verify success
      // path (loginAttempts: 0) both clear it once the user is truly logged in.

      if (user.mfaEnabled) {
        // Fail CLOSED on inconsistent state: a row with mfaEnabled=true but no
        // usable secret must NOT fall through to a single-factor session. Gate on
        // mfaEnabled alone (not mfaEnabled && mfaSecret) and refuse the login if the
        // secret is missing rather than silently skipping the second factor.
        if (!user.mfaSecret) {
          authLog.error(`Login refused: user ${user.id} has mfaEnabled but no mfaSecret (inconsistent MFA state)`);
          return res.status(403).json({ message: "MFA is required but not fully configured for this account; contact an administrator." });
        }
        // Regenerate session ID BEFORE storing pending state to prevent session fixation
        await new Promise<void>((resolve, reject) =>
          req.session.regenerate((err) => err ? reject(err) : resolve())
        );
        (req.session as any).pendingMfaUserId = user.id;
        (req.session as any).pendingMfaAt = Date.now();
        await new Promise<void>((resolve) => req.session.save(() => resolve()));
        return res.json({ mfaRequired: true });
      }

      // Regenerate session ID on login to prevent session fixation attacks
      await new Promise<void>((resolve, reject) =>
        req.session.regenerate((err) => err ? reject(err) : resolve())
      );
      (req.session as any).nativeUserId = user.id;
      (req.session as any).loginAt = Date.now();
      // A password-only session, and stamped as such: sessionAssurance's
      // legacy clause treats an UNSTAMPED native session of an enrolled user as
      // MFA-satisfied (it predates the flag and could only have come through
      // mfa-login-verify). Naming the method here keeps a password-only session
      // out of that clause should the user enrol from another browser later.
      (req.session as any).loginMethod = "password";

      // Cache tenant MFA requirement in session so isAuthenticated can check without a DB round-trip
      const userTenantId = (user as any).tenantId;
      if (userTenantId) {
        const [tenantRow] = await db.select({ mfaRequired: tenants.mfaRequired }).from(tenants).where(eq(tenants.id, userTenantId)).limit(1);
        (req.session as any).tenantMfaRequired = (tenantRow as any)?.mfaRequired || false;
      }

      // Full (single-factor) success — safe to clear the failed-attempt counter now.
      await storage.updateUser(user.id, { lastLoginAt: new Date(), loginAttempts: 0, lockedUntil: null as any });
      await new Promise<void>((resolve) => req.session.save(() => resolve()));
      await recordNativeSession(req, user);

      storage.createSecurityAuditEvent({ eventType: 'login_success', severity: 'low', source: 'authentication', description: `User ${email} logged in successfully`, details: { userId: user.id, email, ip }, userId: user.id, tenantId: (user as any).tenantId || "", ipAddress: ip, userAgent, outcome: 'success' }).catch((err: any) => authLog.error(`Failed to record login_success audit event: ${err?.message ?? String(err)}`));

      recordLoginEvent({ userId: user.id, tenantId: (user as any).tenantId, email, ip, userAgent, success: true });
      res.json({
        success: true,
        user: { id: user.id, email: user.email, role: (user as any).role || 'analyst' },
      });
    } catch (error: any) {
      authLog.error(`Login error: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ message: 'Login failed' });
    }
  });

  app.post('/api/auth/mfa-login-verify', authRateLimiter, async (req: Request, res: Response) => {
    try {
      const pendingUserId = (req.session as any).pendingMfaUserId;
      const pendingAt: number | undefined = (req.session as any).pendingMfaAt;
      if (!pendingUserId || !pendingAt) {
        return res.status(401).json({ message: 'No pending authentication. Please log in first.' });
      }
      if (Date.now() - pendingAt > 5 * 60 * 1000) {
        // Destroy the session to force re-login rather than leaving it dangling
        await new Promise<void>((resolve) => req.session.destroy(() => resolve()));
        return res.status(401).json({ message: 'MFA session expired. Please log in again.' });
      }

      const { code } = req.body;
      if (!code) {
        return res.status(400).json({ message: 'Verification code is required' });
      }

      const [user] = await db.select().from(users).where(eq(users.id, pendingUserId)).limit(1);
      if (!user || !user.mfaSecret) {
        return res.status(401).json({ message: 'Invalid session. Please log in again.' });
      }

      // Enforce account lockout on the MFA step too. Without this, an attacker
      // holding a phished password could brute-force the 6-digit TOTP (rotating
      // source IPs to dodge the per-IP authLimiter) since the MFA path never
      // locked the account. Mirror the password-login lockout policy.
      if (user.lockedUntil && new Date() < user.lockedUntil) {
        const mins = Math.ceil((user.lockedUntil.getTime() - Date.now()) / 60000);
        return res.status(401).json({ message: `Account locked. Try again in ${mins} minutes.` });
      }
      // A user deactivated between the password step and the MFA step must not be
      // able to complete login. Fail closed on explicit false (see the login handler).
      if ((user as any).isActive === false) {
        return res.status(403).json({ message: 'Account is deactivated. Contact your administrator.' });
      }
      // Atomic increment + conditional lock (see storage.registerAuthFailure): the MFA
      // step is the cross-IP backstop the per-IP limiter can't provide, so it must not
      // lose count under a concurrent TOTP-guessing burst.
      const registerMfaFailure = async () => { await storage.registerAuthFailure(user.id); };

      const totp = new OTPAuth.TOTP({
        issuer: 'ExSIEM',
        label: user.email || '',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        secret: OTPAuth.Secret.fromBase32(decryptMfaSecret(user.mfaSecret)),
      });

      const cleanCode = code.replace(/\s/g, '');
      const delta = totp.validate({ token: cleanCode, window: 1 });

      // Reject replayed TOTP codes — a valid code stays valid for ~90s (window:1)
      // so without this check it could be used multiple times within one login session.
      // Record MFA verification outcomes in the durable audit trail — the password
      // step is audited (login_success/failure) but the second factor was not, so a
      // TOTP brute-force or a successful phished-account second factor left no
      // security-audit event for this SIEM's own correlation. Best-effort.
      const ip = req.ip || (req.socket as any)?.remoteAddress || 'unknown';
      const userAgent = req.get?.('User-Agent') || 'unknown';
      const mfaAudit = (outcome: 'success' | 'failure', reason: string, severity: string) => {
        storage.createSecurityAuditEvent({
          eventType: outcome === 'success' ? 'login_success' : 'login_failure',
          severity, source: 'authentication',
          description: `MFA ${outcome} for ${user.email}: ${reason}`,
          details: { userId: user.id, email: user.email, ip, step: 'mfa', reason },
          userId: user.id, tenantId: (user as any).tenantId || '', ipAddress: ip, userAgent, outcome,
        } as any).catch((err: any) => authLog.error(`Failed to record MFA audit event: ${err?.message ?? String(err)}`));
      };

      if (delta !== null && await claimTotpCode(user.id, cleanCode)) {
        await registerMfaFailure();
        mfaAudit('failure', 'totp_replayed', 'high');
        return res.status(401).json({ message: 'TOTP code already used' });
      }

      let backupCodeUsed = false;
      if (delta === null) {
        const backupCodes: string[] = (user.backupCodes as string[]) || [];
        const trimmed = code.trim();
        const hashed = createHash('sha256').update(trimmed).digest('hex');
        // Timing-safe comparison for both hashed (new) and plaintext legacy codes
        const idx = backupCodes.findIndex(stored => {
          try {
            if (stored.length === 64) {
              const a = Buffer.from(stored), b = Buffer.from(hashed);
              return a.length === b.length && timingSafeEqual(a, b);
            }
            // Legacy plaintext — pad to same length for timing-safe compare
            const a = Buffer.from(stored), t = Buffer.from(trimmed.padEnd(stored.length).slice(0, stored.length));
            return stored.length === trimmed.length && timingSafeEqual(a, t);
          } catch { return false; }
        });
        // Consume ATOMICALLY. The old read-modify-write (findIndex → splice →
        // updateUser) was a check-then-mark: N parallel verifies holding the same
        // one-shot code all passed the check before any of them marked it, and
        // across workers the last write won. TOTP was moved to claimOnce() for
        // exactly this reason; backup codes kept the old shape. One UPDATE that
        // both tests membership and removes the element is the claim.
        if (idx !== -1 && (await consumeBackupCode(user.id, backupCodes[idx]))) {
          backupCodeUsed = true;
        } else if (idx !== -1) {
          await registerMfaFailure();
          mfaAudit('failure', 'backup_code_replayed', 'high');
          return res.status(401).json({ message: 'Backup code already used' });
        } else {
          await registerMfaFailure();
          mfaAudit('failure', 'invalid_code', 'high');
          return res.status(401).json({ message: 'Invalid verification code' });
        }
      }

      // Mark TOTP code as consumed so it cannot be replayed within the 90s window
      // (the TOTP code was already consumed atomically by claimTotpCode above)

      // Lazy backfill: a legacy row still holding a plaintext base32 seed is
      // re-encrypted at rest on the first successful verify, so pre-encryption
      // enrollments migrate without a forced re-enroll. (delta !== null means the
      // TOTP validated against the seed, so user.mfaSecret is the real seed.)
      if (delta !== null && !isEncrypted(user.mfaSecret)) {
        try { await storage.updateUser(user.id, { mfaSecret: encryptField(user.mfaSecret) }); }
        catch (e: any) { authLog.warn(`MFA seed backfill-encrypt failed for ${user.id}: ${e?.message ?? String(e)}`); }
      }

      // Regenerate session ID on login to prevent session fixation attacks
      await new Promise<void>((resolve, reject) =>
        req.session.regenerate((err) => err ? reject(err) : resolve())
      );
      (req.session as any).nativeUserId = user.id;
      (req.session as any).loginAt = Date.now();
      // The second factor was verified above (TOTP with the replay claim, or an
      // atomically consumed backup code): this session has PROVEN it, and the
      // flag is what sessionAssurance reads — for every login path alike —
      // rather than inferring it from the user's enrolment state.
      (req.session as any).loginMethod = "password+mfa";
      (req.session as any).mfaVerified = true;
      (req.session as any).mfaVerifiedAt = Date.now();
      const mfaTenantId = (user as any).tenantId;
      if (mfaTenantId) {
        const [mfaTenantRow] = await db.select({ mfaRequired: tenants.mfaRequired }).from(tenants).where(eq(tenants.id, mfaTenantId)).limit(1);
        (req.session as any).tenantMfaRequired = (mfaTenantRow as any)?.mfaRequired || false;
      }
      await storage.updateUser(user.id, { lastLoginAt: new Date(), loginAttempts: 0 });
      await new Promise<void>((resolve) => req.session.save(() => resolve()));
      await recordNativeSession(req, user);

      recordLoginEvent({
        userId: user.id, tenantId: (user as any).tenantId, email: user.email ?? '',
        ip: req.ip || 'unknown', userAgent: req.get('User-Agent') || 'unknown', success: true,
      });
      mfaAudit('success', backupCodeUsed ? 'backup_code' : 'totp', 'low');

      res.json({
        success: true,
        backupCodeUsed,
        user: { id: user.id, email: user.email, role: (user as any).role || 'analyst' },
      });
    } catch (error: any) {
      authLog.error(`MFA login verify error: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ message: 'MFA verification failed' });
    }
  });

  app.post('/api/auth/change-password', authRateLimiter, async (req: Request, res: Response) => {
    try {
      const userId = (req.session as any).nativeUserId;
      if (!userId) {
        return res.status(401).json({ message: 'Not authenticated' });
      }

      const { currentPassword, newPassword } = req.body;
      if (!currentPassword || !newPassword) {
        return res.status(400).json({ message: 'Current password and new password are required' });
      }
      const newPwErr = validatePasswordStrength(newPassword);
      if (newPwErr) {
        return res.status(400).json({ message: newPwErr });
      }

      const [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
      if (!user) {
        return res.status(404).json({ message: 'User not found' });
      }

      const passwordHash = (user as any).passwordHash;
      if (!passwordHash) {
        return res.status(400).json({ message: 'Account uses SSO — password change not applicable' });
      }

      // Honor the account lockout here too. Without it, change-password is an
      // UNTHROTTLED current-password oracle: a session hijacker who holds a live
      // session but not the password could brute-force `currentPassword` — rotating
      // source IPs to defeat the per-IP limiter — and never trip the account lockout
      // that /api/auth/login and the MFA step enforce.
      if (user.lockedUntil && new Date() < user.lockedUntil) {
        const mins = Math.ceil((user.lockedUntil.getTime() - Date.now()) / 60000);
        return res.status(423).json({ message: `Account locked. Try again in ${mins} minutes.` });
      }

      const valid = await verifyPassword(currentPassword, passwordHash);
      if (!valid) {
        // Count this toward the SAME atomic lockout counter the login/MFA steps use,
        // so repeated wrong current-password guesses lock the account.
        const { loginAttempts: attempts } = await storage.registerAuthFailure(userId);
        authLog.warn(`Change-password: invalid current password for user ${userId} (attempt ${attempts})`);
        return res.status(401).json({ message: 'Current password is incorrect' });
      }

      const newHash = await hashPassword(newPassword);
      // A verified current password proves identity — clear any failed-attempt
      // counter/lock (parity with a successful login) so a couple of typos before
      // the correct entry don't linger toward a later login lockout.
      await storage.updateUser(userId, { passwordHash: newHash, loginAttempts: 0, lockedUntil: null } as any);

      // Revoke the user's OTHER sessions so "change your password" actually
      // evicts an attacker who has a hijacked/old session. Keep the caller's
      // current session (sid) so they stay logged in. Covers both native
      // (nativeUserId) and passport (OIDC/SAML) session shapes.
      try {
        const currentSid = req.sessionID;
        // passport.serializeUser stores the WHOLE user object, so the passport
        // shape is sess->'passport'->'user'->>'id' — the old
        // sess->'passport'->>'user' compared the serialized object against a
        // bare id and matched nothing, making the OIDC/SAML arm of this
        // revocation silently inert. Keep both id-bearing shapes.
        await db.execute(sql`
          DELETE FROM sessions
          WHERE sid <> ${currentSid}
            AND (
              sess->>'nativeUserId' = ${userId}
              OR sess->'passport'->>'user' = ${userId}
              OR sess->'passport'->'user'->>'id' = ${userId}
            )
        `);
      } catch (revokeErr: any) {
        authLog.warn(`Could not revoke other sessions on password change: ${revokeErr?.message ?? String(revokeErr)}`);
      }

      authLog.info('Password changed', { userId });
      res.json({ success: true, message: 'Password changed successfully' });
    } catch (error: any) {
      authLog.error(`Change password error: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ message: 'Failed to change password' });
    }
  });

  app.post('/api/auth/logout', (req: Request, res: Response) => {
    (req.session as any).nativeUserId = undefined;
    req.session.destroy((err) => {
      if (err) authLog.error(`Session destroy error: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
      res.clearCookie('connect.sid');
      res.json({ success: true });
    });
  });
}
