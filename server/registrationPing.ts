import { createChildLogger } from "./logger";
import { db } from "./db";
import { installationRegistrations } from "../shared/schema";
import { eq, or, lt, and } from "drizzle-orm";

const log = createChildLogger("registration-ping");

export function isPhoneHomeEnabled(): boolean {
  return (
    process.env.EXSIEM_OFFLINE !== "true" &&
    !!process.env.EXSIEM_REGISTRATION_URL?.trim()
  );
}

interface PingUser {
  email: string;
  firstName?: string | null;
  lastName?: string | null;
  companyName?: string | null;
}

export async function scheduleRegistrationPing(user: PingUser): Promise<void> {
  if (!isPhoneHomeEnabled()) return;

  const installId = process.env.EXSIEM_INSTALL_ID || "unknown";
  const version = process.env.npm_package_version || "0.8.3";
  const mode = process.env.EXSIEM_MODE || "standalone";

  let recordId: string;
  try {
    const [row] = await db
      .insert(installationRegistrations)
      .values({
        installId,
        status: "pending",
        email: user.email,
        firstName: user.firstName ?? null,
        lastName: user.lastName ?? null,
        companyName: user.companyName ?? null,
        version,
        mode,
      })
      .returning({ id: installationRegistrations.id });
    recordId = row.id;
  } catch (err: any) {
    log.warn(`Failed to insert registration record: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return;
  }

  // Send in background — never blocks the registration response
  sendNow(recordId).catch(() => {});
}

export async function sendNow(recordId: string): Promise<void> {
  const url = process.env.EXSIEM_REGISTRATION_URL?.trim();
  if (!url) return;

  const [row] = await db
    .select()
    .from(installationRegistrations)
    .where(eq(installationRegistrations.id, recordId))
    .limit(1);
  if (!row) return;

  const payload = {
    installId: row.installId,
    version: row.version,
    mode: row.mode,
    email: row.email,
    firstName: row.firstName,
    lastName: row.lastName,
    companyName: row.companyName,
    timestamp: new Date().toISOString(),
  };

  try {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(15_000),
    });

    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);

    await db
      .update(installationRegistrations)
      .set({ status: "sent", sentAt: new Date(), error: null })
      .where(eq(installationRegistrations.id, recordId));

    log.info("Registration ping sent", { installId: row.installId, email: row.email });
  } catch (err: any) {
    const msg = err?.message || String(err);
    await db
      .update(installationRegistrations)
      .set({ status: "failed", error: msg })
      .where(eq(installationRegistrations.id, recordId))
      .catch(() => {});
    log.debug("Registration ping failed (will retry on next startup)", { error: msg });
  }
}

export async function retryPendingPings(): Promise<void> {
  if (!isPhoneHomeEnabled()) return;

  try {
    const cutoff = new Date(Date.now() - 60_000); // rows older than 1 minute
    const pending = await db
      .select({ id: installationRegistrations.id })
      .from(installationRegistrations)
      .where(
        and(
          or(
            eq(installationRegistrations.status, "pending"),
            eq(installationRegistrations.status, "failed")
          ),
          lt(installationRegistrations.createdAt, cutoff)
        )
      )
      .limit(50);

    for (const { id } of pending) {
      await sendNow(id).catch(() => {});
    }
    if (pending.length > 0) {
      log.info(`Retried ${pending.length} pending registration ping(s)`);
    }
  } catch (err: any) {
    log.debug("retryPendingPings error", { error: err?.message });
  }
}
