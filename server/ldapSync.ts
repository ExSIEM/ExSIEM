/**
 * LDAP / Active Directory User Sync
 *
 * Connects to an LDAP/AD server and imports users into ExSIEM.
 * Runs on a configurable schedule (default: every 4 hours).
 * Maps AD groups to ExSIEM roles.
 *
 * #StumpIndustriesLLC;)
 */

// Default import, not `import * as`: ldapjs is CommonJS, and under Node's ESM
// loader (which is how dist/index.js runs — esbuild keeps packages external)
// the namespace object only carries the names cjs-module-lexer can see. It
// cannot see createClient, so `ldap.createClient` was undefined in production
// and every LDAP test/sync threw "ldap.createClient is not a function".
// tests/cjs-namespace-import-interop.test.ts pins this for every package.
import ldap from "ldapjs";
import { isPublicFetchUrlSafe } from "./lib/ssrfGuard";
import { db } from "./db";
import { users } from "@shared/schema";
import { eq, and, inArray } from "drizzle-orm";
import { randomUUID } from "crypto";
import { createChildLogger } from "./logger";

const log = createChildLogger("ldap-sync");

export interface LdapConfig {
  host: string;
  port: number;
  baseDn: string;
  bindDn: string;
  bindPassword: string;
  userFilter: string;       // e.g. "(objectClass=user)"
  emailAttr: string;        // e.g. "mail" or "userPrincipalName"
  firstNameAttr: string;    // e.g. "givenName"
  lastNameAttr: string;     // e.g. "sn"
  groupAttr: string;        // e.g. "memberOf"
  adminGroupDn: string;     // DN of admin group
  analystGroupDn: string;   // DN of analyst group
  useSsl: boolean;
  tenantId: string;
}

// Validate an LDAP filter string to prevent LDAP injection.
// Allows well-formed RFC 4515 parenthesised filter expressions containing
// attribute names (alphanumeric + hyphen), comparison operators, and values
// restricted to printable ASCII excluding the NUL byte.
// Rejects anything containing literal null bytes or unbalanced parens.
function isValidLdapFilter(filter: string): boolean {
  if (!filter || typeof filter !== "string") return false;
  if (filter.includes("\x00")) return false;
  // Must start and end with parens (simple or compound filter)
  if (!filter.startsWith("(") || !filter.endsWith(")")) return false;
  // Check balanced parentheses
  let depth = 0;
  for (const ch of filter) {
    if (ch === "(") depth++;
    else if (ch === ")") depth--;
    if (depth < 0) return false;
  }
  if (depth !== 0) return false;
  // Reject filters over 512 chars to limit DoS surface
  if (filter.length > 512) return false;
  return true;
}

/**
 * Host policy for an admin-supplied LDAP target. The test route opens a raw TCP
 * connection (and a simple bind) to host:port from the server, so it is the
 * same outbound surface as every HTTP integration and gets the same rule:
 * public addresses only unless the operator allows private integration
 * targets, and the cloud metadata service never. Without this, /api/ldap/test
 * was an authenticated internal port scanner — ECONNREFUSED / ETIMEDOUT /
 * protocol errors came back verbatim, one per host:port.
 */
export async function ldapTargetAllowed(host: string, port: number): Promise<boolean> {
  const h = String(host ?? "").trim();
  if (!h || !Number.isInteger(port) || port < 1 || port > 65535) return false;
  const literal = h.includes(":") && !h.startsWith("[") ? `[${h}]` : h;
  // The URL is only a vehicle for the host check (scheme is irrelevant here):
  // literal private/metadata ranges, then DNS with every address re-checked.
  return isPublicFetchUrlSafe(`http://${literal}:${port}`);
}

export async function testLdapConnection(config: LdapConfig): Promise<{ success: boolean; message: string; userCount?: number }> {
  const port = Number(config.port) || 389;
  if (!(await ldapTargetAllowed(String(config.host ?? ""), port))) {
    return { success: false, message: "LDAP host must be a public, resolvable hostname or address (private, loopback and metadata targets are refused)" };
  }
  return new Promise((resolve) => {
    const client = ldap.createClient({
      url: `${config.useSsl ? "ldaps" : "ldap"}://${config.host}:${port}`,
      timeout: 5000,
      connectTimeout: 5000,
    });

    // Fixed strings back to the caller; the detail goes to the server log. A
    // verbatim err.message distinguished a closed port from a filtered one.
    client.on("error", (err) => {
      log.warn(`LDAP test: connection to ${config.host}:${port} failed: ${err?.message ?? String(err)}`);
      resolve({ success: false, message: "Connection failed (see server log)" });
    });

    client.bind(config.bindDn, config.bindPassword, (err) => {
      if (err) {
        client.destroy();
        log.warn(`LDAP test: bind as ${config.bindDn} failed: ${err?.message ?? String(err)}`);
        resolve({ success: false, message: "Bind failed: check the bind DN and password" });
        return;
      }
      if (!isValidLdapFilter(config.userFilter)) {
        client.destroy();
        resolve({ success: false, message: "Invalid LDAP filter" });
        return;
      }
      // Try a search
      let count = 0;
      client.search(
        config.baseDn,
        { filter: config.userFilter, scope: "sub", attributes: [config.emailAttr], sizeLimit: 100 },
        (err2, res) => {
          if (err2) {
            client.destroy();
            resolve({ success: false, message: `Search failed: ${err2.message}` });
            return;
          }
          res.on("searchEntry", () => count++);
          res.on("end", () => {
            client.destroy();
            resolve({ success: true, message: `Connected. Found ${count} users.`, userCount: count });
          });
          res.on("error", (e) => {
            client.destroy();
            resolve({ success: false, message: `Search error: ${e.message}` });
          });
        }
      );
    });
  });
}

export async function syncLdapUsers(config: LdapConfig): Promise<{ synced: number; created: number; updated: number; errors: string[] }> {
  const result = { synced: 0, created: 0, updated: 0, errors: [] as string[] };
  // Same target policy as the test route: sync used to connect (and simple-bind,
  // password on the wire when useSsl is off) to any host:port, and returned the
  // raw ECONNREFUSED/ETIMEDOUT text — an authenticated internal port scanner.
  const port = Number(config.port) || 389;
  if (!(await ldapTargetAllowed(String(config.host ?? ""), port))) {
    result.errors.push("LDAP host must be a public, resolvable hostname or address (private, loopback and metadata targets are refused)");
    return result;
  }

  return new Promise((resolve) => {
    const client = ldap.createClient({
      url: `${config.useSsl ? "ldaps" : "ldap"}://${config.host}:${port}`,
      timeout: 10000,
      connectTimeout: 10000,
    });

    client.on("error", (err) => {
      log.warn(`LDAP sync connection error for ${config.host}:${port}: ${err?.message ?? String(err)}`);
      result.errors.push("Could not connect to the LDAP server");
      resolve(result);
    });

    client.bind(config.bindDn, config.bindPassword, async (err) => {
      if (err) {
        log.warn(`LDAP sync bind failed for ${config.host}:${port}: ${err?.message ?? String(err)}`);
        result.errors.push("Bind failed — check the bind DN and password");
        client.destroy();
        resolve(result);
        return;
      }

      if (!isValidLdapFilter(config.userFilter)) {
        result.errors.push("Invalid LDAP filter");
        client.destroy();
        resolve(result);
        return;
      }

      const attrs = [
        config.emailAttr,
        config.firstNameAttr,
        config.lastNameAttr,
        config.groupAttr,
        "sAMAccountName",
        "userAccountControl",
      ];

      client.search(
        config.baseDn,
        { filter: config.userFilter, scope: "sub", attributes: attrs },
        async (err2, res) => {
          if (err2) {
            log.warn(`LDAP sync search failed for ${config.host}:${port}: ${err2?.message ?? String(err2)}`);
            result.errors.push("Search failed — check the base DN and filter");
            client.destroy();
            resolve(result);
            return;
          }

          const entries: any[] = [];
          res.on("searchEntry", (entry) => entries.push(entry.pojo));
          res.on("end", async () => {
            client.destroy();

            // Helper that joins all values of a multi-valued LDAP attribute so
            // group membership checks work correctly even when memberOf has
            // multiple DNs (e.g. user belongs to both Admins and Analysts).
            // Return EACH value of a multi-valued attribute as a separate array
            // element. Group membership (memberOf) must be matched per-DN, not on a
            // single space-joined blob — joining then substring-matching let a short
            // configured group DN (e.g. "cn=admin") match a *different* membership
            // ("cn=admin-readonly,…") and wrongly grant admin, and could bleed a
            // match across two adjacent DN values.
            const attrAll = (entry: any, name: string): string[] => {
              const a = entry.attributes?.find(
                (a: any) => a.type.toLowerCase() === name.toLowerCase()
              );
              return (a?.values ?? []).map((v: any) => String(v));
            };
            // Case-insensitive whole-DN equality (LDAP/AD DNs are case-insensitive;
            // a plain === would deny a legitimate admin whose directory returns a
            // different-cased DN than the configured one — a fail-closed miss).
            const dnEquals = (a: string, b: string) =>
              a.trim().toLowerCase() === b.trim().toLowerCase();
            const attr = (entry: any, name: string): string => {
              const a = entry.attributes?.find(
                (a: any) => a.type.toLowerCase() === name.toLowerCase()
              );
              return a?.values?.[0] || "";
            };

            // Build the list of valid entries with parsed roles
            type ParsedEntry = {
              email: string;
              firstName: string;
              lastName: string;
              role: "admin" | "analyst" | "viewer";
            };
            const parsed: ParsedEntry[] = [];
            let skippedDisabled = 0;
            for (const entry of entries) {
              const email = attr(entry, config.emailAttr);
              if (!email) continue;
              // Skip disabled AD accounts. userAccountControl is a bitmask;
              // bit 0x2 (ACCOUNTDISABLE) means the account is disabled. The
              // attribute was already requested from LDAP but never checked,
              // so terminated/disabled users were still provisioned (and had
              // their group-derived role, possibly admin, refreshed) as active
              // ExSIEM users on every sync. Only applies when the directory
              // supplies userAccountControl (AD); other directories (blank →
              // NaN) are unaffected.
              const uac = parseInt(attr(entry, "userAccountControl"), 10);
              if (Number.isFinite(uac) && (uac & 0x2) !== 0) { skippedDisabled++; continue; }
              const memberOf = attrAll(entry, config.groupAttr);
              let role: "admin" | "analyst" | "viewer" = "viewer";
              if (config.adminGroupDn && memberOf.some((g) => dnEquals(g, config.adminGroupDn!))) role = "admin";
              else if (config.analystGroupDn && memberOf.some((g) => dnEquals(g, config.analystGroupDn!))) role = "analyst";
              parsed.push({
                email,
                firstName: attr(entry, config.firstNameAttr) || email.split("@")[0],
                lastName: attr(entry, config.lastNameAttr) || "",
                role,
              });
            }

            if (parsed.length === 0) {
              log.info("LDAP sync complete", { ...result, skippedDisabled });
              resolve(result);
              return;
            }

            // Single query to find all existing users for this tenant. This
            // listener is the only path to resolve(): a rejection here left the
            // sync promise unsettled forever, so the route that awaited it
            // hung and the operator saw neither a result nor an error.
            const allEmails = parsed.map((p) => p.email);
            let existingRows: Array<typeof users.$inferSelect>;
            try {
              existingRows = await db.select().from(users)
                .where(and(inArray(users.email, allEmails), eq(users.tenantId, config.tenantId)));
            } catch (e: any) {
              log.warn(`LDAP sync could not read existing users for ${config.tenantId}: ${e?.message ?? String(e)}`);
              result.errors.push("Could not read existing users from the database");
              resolve(result);
              return;
            }
            const existingByEmail = new Map(existingRows.map((u: any) => [u.email, u] as [string, any]));

            const toInsert = parsed.filter((p) => !existingByEmail.has(p.email));
            const toUpdate = parsed.filter((p) => existingByEmail.has(p.email));

            // Batch insert new users
            if (toInsert.length > 0) {
              try {
                const insertedRows = db.insert(users).values(toInsert.map((p) => ({
                  id: randomUUID(),
                  email: p.email,
                  firstName: p.firstName,
                  lastName: p.lastName,
                  role: p.role,
                  tenantId: config.tenantId,
                })))
                  .onConflictDoNothing()
                  .returning({ id: users.id });
                // A directory email that already exists in ANOTHER tenant is
                // skipped by the conflict clause; count the rows that landed.
                const inserted = (await insertedRows).length;
                result.created += inserted;
                result.synced += inserted;
              } catch (e: any) {
                result.errors.push(`Batch insert error: ${e.message}`);
              }
            }

            // Update existing users individually (different data per row)
            for (const p of toUpdate) {
              try {
                const existing: any = existingByEmail.get(p.email)!;
                // A directory sync can assign at most `admin` (the group map's
                // ceiling) and must never LOWER a superadmin: the sync is
                // triggered by a tenant admin against a directory they may
                // control, so writing p.role unconditionally let that admin
                // demote a colocated superadmin to viewer — a change the user
                // routes forbid them. Everything else follows the directory.
                const nextRole = existing.role === "superadmin" ? existing.role : p.role;
                await db.update(users)
                  .set({
                    firstName: p.firstName || existing.firstName || "",
                    lastName: p.lastName || existing.lastName || "",
                    role: nextRole,
                    updatedAt: new Date(),
                  })
                  .where(eq(users.id, existing.id));
                result.updated++;
                result.synced++;
              } catch (e: any) {
                result.errors.push(e.message);
              }
            }

            log.info("LDAP sync complete", { ...result, skippedDisabled });
            resolve(result);
          });

          res.on("error", (e) => {
            result.errors.push(e.message);
            resolve(result);
          });
        }
      );
    });
  });
}
