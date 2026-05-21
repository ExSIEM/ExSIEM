/**
 * LDAP / Active Directory User Sync
 *
 * Connects to an LDAP/AD server and imports users into ExSIEM.
 * Runs on a configurable schedule (default: every 4 hours).
 * Maps AD groups to ExSIEM roles.
 */

import * as ldap from "ldapjs";
import { db } from "./db";
import { users } from "@shared/schema";
import { eq, and } from "drizzle-orm";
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

export async function testLdapConnection(config: LdapConfig): Promise<{ success: boolean; message: string; userCount?: number }> {
  return new Promise((resolve) => {
    const client = ldap.createClient({
      url: `${config.useSsl ? "ldaps" : "ldap"}://${config.host}:${config.port}`,
      timeout: 5000,
      connectTimeout: 5000,
    });

    client.on("error", (err) => {
      resolve({ success: false, message: `Connection failed: ${err.message}` });
    });

    client.bind(config.bindDn, config.bindPassword, (err) => {
      if (err) {
        client.destroy();
        resolve({ success: false, message: `Bind failed: ${err.message}` });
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

  return new Promise((resolve) => {
    const client = ldap.createClient({
      url: `${config.useSsl ? "ldaps" : "ldap"}://${config.host}:${config.port}`,
      timeout: 10000,
      connectTimeout: 10000,
    });

    client.on("error", (err) => {
      result.errors.push(err.message);
      resolve(result);
    });

    client.bind(config.bindDn, config.bindPassword, async (err) => {
      if (err) {
        result.errors.push(`Bind: ${err.message}`);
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
            result.errors.push(`Search: ${err2.message}`);
            client.destroy();
            resolve(result);
            return;
          }

          const entries: any[] = [];
          res.on("searchEntry", (entry) => entries.push(entry.pojo));
          res.on("end", async () => {
            client.destroy();
            for (const entry of entries) {
              try {
                const attr = (name: string): string => {
                  const a = entry.attributes?.find(
                    (a: any) => a.type.toLowerCase() === name.toLowerCase()
                  );
                  return a?.values?.[0] || "";
                };

                const email = attr(config.emailAttr);
                if (!email) continue;

                // Determine role from group membership
                const memberOf: string = attr(config.groupAttr) || "";
                let role: "admin" | "analyst" | "viewer" = "viewer";
                if (config.adminGroupDn && memberOf.includes(config.adminGroupDn)) role = "admin";
                else if (config.analystGroupDn && memberOf.includes(config.analystGroupDn)) role = "analyst";

                // Upsert
                const existing = await db
                  .select()
                  .from(users)
                  .where(and(eq(users.email, email), eq(users.tenantId, config.tenantId)))
                  .limit(1);

                if (existing.length > 0) {
                  await db
                    .update(users)
                    .set({
                      firstName: attr(config.firstNameAttr) || existing[0].firstName || "",
                      lastName: attr(config.lastNameAttr) || existing[0].lastName || "",
                      role,
                      updatedAt: new Date(),
                    })
                    .where(eq(users.id, existing[0].id));
                  result.updated++;
                } else {
                  await db.insert(users).values({
                    id: randomUUID(),
                    email,
                    firstName: attr(config.firstNameAttr) || email.split("@")[0],
                    lastName: attr(config.lastNameAttr) || "",
                    role,
                    tenantId: config.tenantId,
                  });
                  result.created++;
                }
                result.synced++;
              } catch (e: any) {
                result.errors.push(e.message);
              }
            }
            log.info("LDAP sync complete", result);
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
