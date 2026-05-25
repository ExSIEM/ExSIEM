import { Express, Request, Response } from 'express';
import { createChildLogger } from "./logger";
const authLog = createChildLogger("local-auth");
import bcrypt from 'bcrypt';
import * as OTPAuth from 'otpauth';
import { createHash, timingSafeEqual } from 'crypto';
import { storage } from './storage';
import { db } from './db';
import { users, tenants } from '../shared/schema';
import { eq, count, sql } from 'drizzle-orm';
import { authLimiter as authRateLimiter } from './security';
import { seedOutOfBoxRules } from './outOfBoxRules';
import { seedOutOfBoxPlaybooks } from './outOfBoxPlaybooks';
import { scheduleRegistrationPing } from './registrationPing';

const SALT_ROUNDS = 12;

// Pre-computed dummy hash used to run bcrypt.compare() even when user not found,
// preventing timing-based email enumeration attacks.
const DUMMY_HASH = '$2b$12$invalidhashfortimingXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX';

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, SALT_ROUNDS);
}

export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return bcrypt.compare(password, hash);
}

export async function isFirstInstall(): Promise<boolean> {
  try {
    const [result] = await db.select({ total: count() }).from(users);
    return Number(result?.total || 0) === 0;
  } catch {
    return false;
  }
}

export function setupLocalAuth(app: Express) {
  app.get('/api/auth/setup-status', async (_req: Request, res: Response) => {
    try {
      const firstInstall = await isFirstInstall();
      res.json({ firstInstall });
    } catch (error: any) {
      authLog.error(`GET /api/auth/setup-status failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ message: 'Failed to check setup status' });
    }
  });

  app.post('/api/auth/register', authRateLimiter, async (req: Request, res: Response) => {
    try {
      const { email, password, firstName, lastName, companyName } = req.body;
      if (!email || !password) {
        return res.status(400).json({ message: 'Email and password are required' });
      }
      if (password.length < 8) {
        return res.status(400).json({ message: 'Password must be at least 8 characters' });
      }

      const passwordHash = await hashPassword(password);
      const userId = crypto.randomUUID();

      // Acquire a PostgreSQL advisory lock so that two concurrent first-install
      // requests cannot both pass the "no users yet" check and both become admins.
      let user: any;
      await db.transaction(async (tx: typeof db) => {
        await tx.execute(sql`SELECT pg_advisory_xact_lock(7389274910)`);
        const [result] = await tx.select({ total: count() }).from(users);
        if (Number(result?.total || 0) !== 0) {
          throw Object.assign(new Error('Registration is closed'), { code: 'CLOSED' });
        }
        user = await storage.upsertUser({
          id: userId,
          email,
          firstName: firstName || null,
          lastName: lastName || null,
          companyName: companyName || null,
          passwordHash,
          role: 'admin',
        } as any);
      });
      if (!user) throw new Error('User creation failed');

      (req.session as any).nativeUserId = user.id;
      (req.session as any).loginAt = Date.now();
      await new Promise<void>((resolve) => req.session.save(() => resolve()));

      // Seed out-of-box correlation rules and SOAR playbooks for the new tenant
      seedOutOfBoxRules().catch((e: any) => authLog.warn(`Rule seeding skipped: ${e?.message ?? String(e)}`));
      seedOutOfBoxPlaybooks().catch((e: any) => authLog.warn(`Playbook seeding skipped: ${e?.message ?? String(e)}`));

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
        storage.createSecurityAuditEvent({ eventType: 'login_failure', severity: 'high', source: 'authentication', description: `Failed login attempt for unknown email: ${email}`, details: { email, ip }, ipAddress: ip, userAgent, outcome: 'failure' }).catch(() => {});
        return res.status(401).json({ message: 'Invalid email or password' });
      }

      if (user.lockedUntil && new Date() < user.lockedUntil) {
        const mins = Math.ceil((user.lockedUntil.getTime() - Date.now()) / 60000);
        storage.createSecurityAuditEvent({ eventType: 'login_failure', severity: 'high', source: 'authentication', description: `Login attempt for locked account: ${email}`, details: { userId: user.id, email, ip }, userId: user.id, tenantId: (user as any).tenantId || "", ipAddress: ip, userAgent, outcome: 'failure' }).catch(() => {});
        return res.status(401).json({ message: `Account locked. Try again in ${mins} minutes.` });
      }

      const passwordHash = (user as any).passwordHash;
      if (!passwordHash) {
        return res.status(401).json({ message: 'This account uses SSO. Use the SSO login option.' });
      }

      const valid = await verifyPassword(password, passwordHash);
      if (!valid) {
        const attempts = (user.loginAttempts || 0) + 1;
        const updateData: any = { loginAttempts: attempts, updatedAt: new Date() };
        if (attempts >= 5) {
          updateData.lockedUntil = new Date(Date.now() + 30 * 60 * 1000);
        }
        await storage.updateUser(user.id, updateData);
        storage.createSecurityAuditEvent({ eventType: 'login_failure', severity: 'high', source: 'authentication', description: `Failed login attempt for ${email}: invalid password (attempt ${attempts})`, details: { userId: user.id, email, ip, attempts }, userId: user.id, tenantId: (user as any).tenantId || "", ipAddress: ip, userAgent, outcome: 'failure' }).catch(() => {});
        return res.status(401).json({ message: 'Invalid email or password' });
      }

      await storage.updateUser(user.id, { loginAttempts: 0, lockedUntil: null as any, updatedAt: new Date() });

      if (user.mfaEnabled && user.mfaSecret) {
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

      // Cache tenant MFA requirement in session so isAuthenticated can check without a DB round-trip
      const userTenantId = (user as any).tenantId;
      if (userTenantId) {
        const [tenantRow] = await db.select({ mfaRequired: tenants.mfaRequired }).from(tenants).where(eq(tenants.id, userTenantId)).limit(1);
        (req.session as any).tenantMfaRequired = (tenantRow as any)?.mfaRequired || false;
      }

      await storage.updateUser(user.id, { lastLoginAt: new Date() });
      await new Promise<void>((resolve) => req.session.save(() => resolve()));

      storage.createSecurityAuditEvent({ eventType: 'login_success', severity: 'low', source: 'authentication', description: `User ${email} logged in successfully`, details: { userId: user.id, email, ip }, userId: user.id, tenantId: (user as any).tenantId || "", ipAddress: ip, userAgent, outcome: 'success' }).catch(() => {});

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

      const totp = new OTPAuth.TOTP({
        issuer: 'ExSIEM',
        label: user.email || '',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        secret: OTPAuth.Secret.fromBase32(user.mfaSecret),
      });

      const delta = totp.validate({ token: code.replace(/\s/g, ''), window: 1 });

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
        if (idx !== -1) {
          backupCodeUsed = true;
          const newCodes = [...backupCodes];
          newCodes.splice(idx, 1);
          await storage.updateUser(user.id, { backupCodes: newCodes });
        } else {
          return res.status(401).json({ message: 'Invalid verification code' });
        }
      }

      // Regenerate session ID on login to prevent session fixation attacks
      await new Promise<void>((resolve, reject) =>
        req.session.regenerate((err) => err ? reject(err) : resolve())
      );
      (req.session as any).nativeUserId = user.id;
      (req.session as any).loginAt = Date.now();
      const mfaTenantId = (user as any).tenantId;
      if (mfaTenantId) {
        const [mfaTenantRow] = await db.select({ mfaRequired: tenants.mfaRequired }).from(tenants).where(eq(tenants.id, mfaTenantId)).limit(1);
        (req.session as any).tenantMfaRequired = (mfaTenantRow as any)?.mfaRequired || false;
      }
      await storage.updateUser(user.id, { lastLoginAt: new Date(), loginAttempts: 0 });
      await new Promise<void>((resolve) => req.session.save(() => resolve()));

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
      if (newPassword.length < 8) {
        return res.status(400).json({ message: 'New password must be at least 8 characters' });
      }

      const [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
      if (!user) {
        return res.status(404).json({ message: 'User not found' });
      }

      const passwordHash = (user as any).passwordHash;
      if (!passwordHash) {
        return res.status(400).json({ message: 'Account uses SSO — password change not applicable' });
      }

      const valid = await verifyPassword(currentPassword, passwordHash);
      if (!valid) {
        return res.status(401).json({ message: 'Current password is incorrect' });
      }

      const newHash = await hashPassword(newPassword);
      await storage.updateUser(userId, { passwordHash: newHash } as any);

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
