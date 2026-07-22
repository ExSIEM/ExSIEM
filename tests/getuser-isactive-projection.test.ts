/**
 * storage.getUser / getUserByEmail must project isActive (OIDC audit F1, HIGH).
 *
 * Every account-deactivation guard on the OIDC, SAML, and API-key paths is written
 * `(dbUser as any).isActive === false` (server/auth.ts). Those guards read the
 * object returned by storage.getUser(). The getUser/getUserByEmail projections use
 * an explicit column list that OMITTED users.isActive — so the field was always
 * `undefined`, `undefined === false` is always false, and NONE of the guards ever
 * fired: a deactivated/offboarded user could re-login via SSO and their API keys
 * kept authenticating. (Native login reads the full row separately, masking it.)
 *
 * This test asserts both projections now select isActive, and that the guards that
 * depend on it are present in auth.ts.
 *
 * Source-invariant.
 *
 * Usage: npx tsx tests/getuser-isactive-projection.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const storage = readFileSync(join(__dirname, "..", "server", "storage.ts"), "utf8");
const auth = readFileSync(join(__dirname, "..", "server", "auth.ts"), "utf8");

console.log("getUser projects isActive (storage.ts):");
const guIdx = storage.indexOf("async getUser(id: string): Promise<UserWithRole");
const guBody = storage.slice(guIdx, storage.indexOf(".where(eq(users.id, id))", guIdx));
ok(guIdx !== -1, "getUser located");
ok(/isActive:\s*users\.isActive/.test(guBody), "getUser projection selects users.isActive");

console.log("\ngetUserByEmail projects isActive (storage.ts):");
const geIdx = storage.indexOf("async getUserByEmail(email: string): Promise<UserWithRole");
const geBody = storage.slice(geIdx, storage.indexOf(".where(eq(users.email, email))", geIdx));
ok(geIdx !== -1, "getUserByEmail located");
ok(/isActive:\s*users\.isActive/.test(geBody), "getUserByEmail projection selects users.isActive");

console.log("\nDeactivation guards that depend on it are present (auth.ts):");
const guardCount = (auth.match(/\(dbUser as any\)\.isActive === false/g) || []).length;
ok(guardCount >= 4, `auth.ts has the isActive deactivation guards (found ${guardCount}, expect >= 4: OIDC login, native re-check, api-key, OIDC re-check)`);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
