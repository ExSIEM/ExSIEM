/**
 * Certificates — the server's own certificate authority, its HTTPS certificate,
 * and the certificate it signs Windows agent installers with. One module, one
 * screen (System → Certificates), so an operator never has to leave ExSIEM to
 * make the deployment trustworthy.
 *
 * WHY THE SERVER SIGNS
 * ====================
 * A Windows installer is trusted when it carries an Authenticode signature from
 * a certificate the endpoint trusts. Every installer ExSIEM hands out was, in
 * practice, unsigned:
 *   - the per-agent MSI has its URL and key baked into the Property table, which
 *     breaks any signature the generic package carried (server/agentMsi.ts);
 *   - ExSIEMAgent.exe is built on this server from node.exe, whose signature is
 *     removed before injection because it would no longer match (agentExe.ts).
 * "Sign it with your organisation's certificate" was left as the operator's
 * step, with no tool to do it on Linux. osslsigncode is that tool: it signs MSI
 * and PE files here, so once a code-signing certificate is configured the
 * server signs each installer as it is produced — the baked ones included.
 *
 * WHERE THE CERTIFICATE COMES FROM
 * ================================
 * Either the operator uploads one (a PFX from their own CA or a commercial
 * one), or the server issues one from its INTERNAL CA. The internal CA is what
 * makes this work out of the box: it is generated here, its certificate is
 * downloaded once and pushed to endpoints (Group Policy, Intune, or one
 * PowerShell line), and from then on every installer this server signs — and
 * an HTTPS certificate it issues — is trusted there without buying anything.
 *
 * The same CA can issue the HTTPS certificate. That matters for agents more
 * than for browsers: an agent bakes the root of the chain it was installed
 * against (lib/serverTrustAnchor.ts, mode "anchor"), so a leaf renewed from the
 * SAME CA is accepted without touching the fleet, where replacing install.sh's
 * self-signed certificate with any other certificate is not.
 *
 * WHAT THIS COSTS, SAID PLAINLY
 * =============================
 *  - A self-issued certificate is trusted only where the CA has been deployed.
 *    SmartScreen reputation is a separate thing a private CA never earns; on a
 *    domain that trusts the CA, Windows shows the publisher instead of
 *    "Unknown publisher".
 *  - The CA's private key lives on this server, encrypted with the field key.
 *    Anyone who controls the server could sign software the endpoints trust —
 *    which the agent update channel already lets them do, since the server
 *    ships the code its agents run as SYSTEM. The CA adds little to that
 *    exposure, but it is exposure, and the screen says so.
 *
 * STORAGE. Each private item is one row in system_settings, AES-GCM encrypted
 * with FIELD_ENCRYPTION_KEY and bound to its row's key (security.encryptField
 * context). The row names contain "private", which the generic settings read
 * route (GET /api/system/settings) redacts.
 *
 * TOOLS. openssl (already an install prerequisite: install.sh uses it for the
 * self-signed certificate) issues certificates; osslsigncode signs. Both are
 * run with execFile in a private temporary directory, with key material in
 * 0600 files and passwords passed by file — never on a command line, which any
 * local user can read from /proc.
 *
 * tests/certificates-sign-the-agent-installers.test.ts
 */
import { execFile, execFileSync } from "child_process";
import { X509Certificate, createHash, createPrivateKey, randomBytes } from "crypto";
import { existsSync, mkdirSync, promises as fs, readFileSync, renameSync, statSync, writeFileSync } from "fs";
import { hostname as osHostname, tmpdir } from "os";
import { join } from "path";
import { isIP } from "net";
import { promisify } from "util";
import { createChildLogger } from "./logger";
import { AcmeError, LETS_ENCRYPT_DIRECTORY, LETS_ENCRYPT_STAGING_DIRECTORY, newAccountKeyPem, obtainCertificate } from "./acme";

const pexecFile = promisify(execFile);
const log = createChildLogger("certificates");

export const CERT_SETTING_KEYS = {
  ca: "certificates_private_internal_ca",
  signing: "certificates_private_code_signing",
  csr: "certificates_private_https_csr",
  acme: "certificates_private_acme",
  acmeChallenges: "certificates_private_acme_challenges",
} as const;
type SettingKey = (typeof CERT_SETTING_KEYS)[keyof typeof CERT_SETTING_KEYS];

export const CODE_SIGNING_EKU = "1.3.6.1.5.5.7.3.3";

/** Lifetimes. The TLS leaf stays inside the 825 days Apple platforms accept
 *  from any CA, private ones included; the CA outlives the leaves it issues. */
export const CERT_LIFETIME_DAYS = { ca: 3650, tls: 825, codeSigning: 1095 } as const;

export class CertificateError extends Error {
  constructor(message: string, public status = 400) { super(message); }
}

// ── Stored items ─────────────────────────────────────────────────────────────

interface StoredCa { certPem: string; keyPem: string; createdAt: string }
interface StoredSigning {
  source: "internal-ca" | "uploaded";
  /** PKCS#12 written by THIS server (modern algorithms), base64. An uploaded
   *  PFX is unpacked and re-packed, so a legacy RC2 file from an old Windows
   *  export signs the same as any other. */
  pfxB64: string;
  password: string;
  certPem: string;
  chainPem: string;
  createdAt: string;
}
interface StoredCsr { keyPem: string; csrPem: string; names: string[]; createdAt: string }

/** Tests run without a database: they swap in a map holding the same
 *  ENCRYPTED strings the table would, so the encryption path is still the one
 *  exercised. Never set outside tests. */
let _memoryStore: Map<string, string> | null = null;
export function _useMemoryStoreForTest(on: boolean): void { _memoryStore = on ? new Map() : null; }
export function _memoryStoreForTest(): Map<string, string> | null { return _memoryStore; }

async function readSetting<T>(key: SettingKey): Promise<T | null> {
  if (_memoryStore) {
    const { decryptField } = await import("./security");
    const v = _memoryStore.get(key);
    return v ? (JSON.parse(decryptField(v, `system_settings:${key}`)) as T) : null;
  }
  const [{ db }, { systemSettings }, { eq }, { decryptField }] = await Promise.all([
    import("./db"), import("@shared/schema"), import("drizzle-orm"), import("./security"),
  ]);
  const [row] = await db.select().from(systemSettings).where(eq(systemSettings.key, key)).limit(1);
  if (!row?.value) return null;
  return JSON.parse(decryptField(row.value, `system_settings:${key}`)) as T;
}

async function writeSetting(key: SettingKey, value: unknown | null): Promise<void> {
  if (_memoryStore) {
    const { encryptField } = await import("./security");
    if (value === null) _memoryStore.delete(key);
    else _memoryStore.set(key, encryptField(JSON.stringify(value), `system_settings:${key}`));
    return;
  }
  const [{ db }, { systemSettings }, { eq }, { encryptField }] = await Promise.all([
    import("./db"), import("@shared/schema"), import("drizzle-orm"), import("./security"),
  ]);
  if (value === null) {
    await db.delete(systemSettings).where(eq(systemSettings.key, key));
    return;
  }
  const enc = encryptField(JSON.stringify(value), `system_settings:${key}`);
  await db.insert(systemSettings).values({ key, value: enc, updatedAt: new Date() })
    .onConflictDoUpdate({ target: systemSettings.key, set: { value: enc, updatedAt: new Date() } });
}

// ── Tools ────────────────────────────────────────────────────────────────────

function toolPresent(tool: string, args: string[]): boolean {
  try {
    // Presence, not exit status: both print usage and exit non-zero on --help
    // in some builds. Only ENOENT means "not installed".
    execFileSync(tool, args, { stdio: "ignore", timeout: 5000 });
    return true;
  } catch (e: any) {
    return e?.code !== "ENOENT";
  }
}

let _tools: { at: number; openssl: boolean; osslsigncode: boolean } | null = null;
export function _resetCertificateToolsForTest(): void { _tools = null; }
export function certificateTools(): { openssl: boolean; osslsigncode: boolean } {
  if (!_tools || Date.now() - _tools.at >= 60_000) {
    _tools = { at: Date.now(), openssl: toolPresent("openssl", ["version"]), osslsigncode: toolPresent("osslsigncode", ["--version"]) };
  }
  return { openssl: _tools.openssl, osslsigncode: _tools.osslsigncode };
}

async function withWorkDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = await fs.mkdtemp(join(tmpdir(), "exsiem-cert-"));
  await fs.chmod(dir, 0o700);
  try { return await fn(dir); } finally { await fs.rm(dir, { recursive: true, force: true }); }
}

async function openssl(args: string[], cwd: string): Promise<string> {
  try {
    const { stdout } = await pexecFile("openssl", args, { cwd, timeout: 60_000, maxBuffer: 8 * 1024 * 1024 });
    return stdout;
  } catch (e: any) {
    if (e?.code === "ENOENT") throw new CertificateError("openssl is not installed on the ExSIEM server (apt install openssl)", 503);
    const detail = String(e?.stderr || e?.message || e).split("\n").filter(Boolean).slice(-2).join(" ").slice(0, 300);
    throw new CertificateError(`openssl failed: ${detail}`, 500);
  }
}

// ── Names ────────────────────────────────────────────────────────────────────

const DNS_NAME = /^(?=.{1,253}$)(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i;

/** Hostnames and IP addresses for a TLS certificate: trimmed, de-duplicated,
 *  each one a DNS name or an IP literal. Anything else is refused by name. */
export function normaliseHostNames(input: unknown): string[] {
  if (!Array.isArray(input)) throw new CertificateError("hostnames must be a list");
  const out: string[] = [];
  for (const raw of input) {
    if (typeof raw !== "string") throw new CertificateError("hostnames must be strings");
    const n = raw.trim().toLowerCase().replace(/^\[|\]$/g, "");
    if (!n) continue;
    if (!isIP(n) && !DNS_NAME.test(n)) throw new CertificateError(`"${raw.slice(0, 80)}" is not a hostname or IP address`);
    if (!out.includes(n)) out.push(n);
  }
  if (out.length === 0) throw new CertificateError("Name at least one hostname or IP address the server is reached by");
  if (out.length > 50) throw new CertificateError("At most 50 names");
  return out;
}

/** A value safe inside an openssl -subj component: printable, no separators. */
function subjectPart(s: string, fallback: string): string {
  const clean = String(s ?? "").replace(/[^A-Za-z0-9 .,_()'-]/g, "").replace(/\s+/g, " ").trim().slice(0, 64);
  return clean || fallback;
}

function sanExtension(names: string[]): string {
  return names.map((n) => (isIP(n) ? `IP:${n}` : `DNS:${n}`)).join(",");
}

/** Names the server is likely reached by — a starting point the screen shows
 *  for editing, never applied without the operator seeing it. */
export function suggestedHostNames(requestHost?: string): string[] {
  const names: string[] = [];
  const add = (h?: string | null) => {
    const n = (h ?? "").trim().toLowerCase().replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
    if (n && (isIP(n) || DNS_NAME.test(n)) && !names.includes(n)) names.push(n);
  };
  try { if (process.env.PUBLIC_BASE_URL) add(new URL(process.env.PUBLIC_BASE_URL).hostname); } catch { /* not a URL */ }
  add(requestHost);
  add(osHostname());
  return names;
}

// ── Certificate facts ────────────────────────────────────────────────────────

export interface CertSummary {
  subject: string;
  issuer: string;
  notBefore: string;
  notAfter: string;
  daysLeft: number;
  sha256: string;
  names?: string[];
}

export function summarise(pem: string): CertSummary {
  const c = new X509Certificate(pem);
  const notAfter = new Date(c.validTo);
  const names = (c.subjectAltName || "").split(",").map((s) => s.trim().replace(/^(DNS|IP Address):/i, "")).filter(Boolean);
  return {
    subject: c.subject.replace(/\n/g, ", "),
    issuer: c.issuer.replace(/\n/g, ", "),
    notBefore: new Date(c.validFrom).toISOString(),
    notAfter: notAfter.toISOString(),
    daysLeft: Math.floor((notAfter.getTime() - Date.now()) / 86_400_000),
    sha256: c.fingerprint256.replace(/:/g, "").toLowerCase(),
    ...(names.length ? { names } : {}),
  };
}

/** Every PEM certificate in a bundle, in order. */
export function splitPem(bundle: string): string[] {
  return bundle.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)?.map((p) => p + "\n") ?? [];
}

// ── Internal CA ──────────────────────────────────────────────────────────────

export async function getInternalCa(): Promise<StoredCa | null> {
  return readSetting<StoredCa>(CERT_SETTING_KEYS.ca);
}

/**
 * Create the internal CA. Refuses to replace an existing one unless told to:
 * every endpoint that trusts the old CA stops trusting what the new one issues,
 * and agents anchored on it refuse the server.
 */
export async function createInternalCa(opts: { organisation?: string; replace?: boolean }): Promise<CertSummary> {
  if (!opts.replace && (await getInternalCa())) {
    throw new CertificateError("An internal CA already exists. Replacing it un-trusts everything it issued; pass replace to do it anyway.", 409);
  }
  const org = subjectPart(opts.organisation ?? "", "ExSIEM");
  const host = subjectPart(osHostname(), "server");
  const ca = await withWorkDir(async (dir) => {
    await openssl([
      "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-nodes",
      "-keyout", "ca.key", "-out", "ca.crt", "-days", String(CERT_LIFETIME_DAYS.ca),
      "-subj", `/O=${org}/CN=${org} ExSIEM Internal CA (${host})`,
      "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
      "-addext", "keyUsage=critical,keyCertSign,cRLSign",
      "-addext", "subjectKeyIdentifier=hash",
    ], dir);
    return { certPem: await fs.readFile(join(dir, "ca.crt"), "utf8"), keyPem: await fs.readFile(join(dir, "ca.key"), "utf8") };
  });
  await writeSetting(CERT_SETTING_KEYS.ca, { ...ca, createdAt: new Date().toISOString() } satisfies StoredCa);
  return summarise(ca.certPem);
}

/** Issue a leaf from the internal CA. */
async function issueFromCa(kind: "tls" | "codeSigning", subject: string, names: string[] = []): Promise<{ certPem: string; keyPem: string; caPem: string }> {
  const ca = await getInternalCa();
  if (!ca) throw new CertificateError("Create the internal CA first", 409);
  return withWorkDir(async (dir) => {
    await fs.writeFile(join(dir, "ca.crt"), ca.certPem, { mode: 0o600 });
    await fs.writeFile(join(dir, "ca.key"), ca.keyPem, { mode: 0o600 });
    const ext = kind === "tls"
      ? [
          "basicConstraints=critical,CA:FALSE",
          "keyUsage=critical,digitalSignature,keyEncipherment",
          "extendedKeyUsage=serverAuth",
          `subjectAltName=${sanExtension(names)}`,
        ]
      : [
          "basicConstraints=critical,CA:FALSE",
          "keyUsage=critical,digitalSignature",
          "extendedKeyUsage=codeSigning",
        ];
    ext.push("subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid,issuer");
    await fs.writeFile(join(dir, "leaf.ext"), ext.join("\n") + "\n");
    await openssl(["req", "-new", "-newkey", kind === "tls" ? "rsa:2048" : "rsa:3072", "-nodes",
      "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", subject], dir);
    await openssl(["x509", "-req", "-in", "leaf.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
      "-set_serial", "0x" + randomBytes(16).toString("hex").replace(/^[89a-f]/, "1"),
      "-days", String(kind === "tls" ? CERT_LIFETIME_DAYS.tls : CERT_LIFETIME_DAYS.codeSigning),
      "-sha256", "-extfile", "leaf.ext", "-out", "leaf.crt"], dir);
    return {
      certPem: await fs.readFile(join(dir, "leaf.crt"), "utf8"),
      keyPem: await fs.readFile(join(dir, "leaf.key"), "utf8"),
      caPem: ca.certPem,
    };
  });
}

// ── HTTPS ────────────────────────────────────────────────────────────────────

/**
 * An HTTPS certificate from the internal CA. Returned as a FULL CHAIN (leaf,
 * then the CA): nginx sends what the file holds, and an agent can only anchor
 * on a root the server actually presents (serverTrustAnchor.ts).
 */
export async function issueHttpsFromCa(hostnames: unknown): Promise<{ certPem: string; keyPem: string; summary: CertSummary }> {
  const names = normaliseHostNames(hostnames);
  const cn = names.find((n) => !isIP(n) && !n.startsWith("*.")) ?? names[0];
  const r = await issueFromCa("tls", `/CN=${subjectPart(cn, "exsiem")}`, names);
  return { certPem: r.certPem + r.caPem, keyPem: r.keyPem, summary: summarise(r.certPem) };
}

/**
 * A key and signing request for the customer's own CA. The key never leaves
 * this server; it waits (encrypted) for the signed certificate to come back.
 */
export async function createHttpsCsr(input: { hostnames: unknown; organisation?: string }): Promise<{ csrPem: string; names: string[] }> {
  const names = normaliseHostNames(input.hostnames);
  const cn = names.find((n) => !isIP(n) && !n.startsWith("*.")) ?? names[0];
  const org = input.organisation ? `/O=${subjectPart(input.organisation, "ExSIEM")}` : "";
  const r = await withWorkDir(async (dir) => {
    await openssl(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "r.csr",
      "-subj", `${org}/CN=${subjectPart(cn, "exsiem")}`,
      "-addext", `subjectAltName=${sanExtension(names)}`,
      "-addext", "extendedKeyUsage=serverAuth",
      "-addext", "keyUsage=critical,digitalSignature,keyEncipherment"], dir);
    return { keyPem: await fs.readFile(join(dir, "k.pem"), "utf8"), csrPem: await fs.readFile(join(dir, "r.csr"), "utf8") };
  });
  await writeSetting(CERT_SETTING_KEYS.csr, { ...r, names, createdAt: new Date().toISOString() } satisfies StoredCsr);
  return { csrPem: r.csrPem, names };
}

export async function getPendingCsr(): Promise<StoredCsr | null> {
  return readSetting<StoredCsr>(CERT_SETTING_KEYS.csr);
}

export async function discardPendingCsr(): Promise<void> {
  await writeSetting(CERT_SETTING_KEYS.csr, null);
}

/** The key for a certificate signed from our CSR — or null when the
 *  certificate is not for the pending key. */
export async function pendingKeyFor(certPem: string): Promise<string | null> {
  const csr = await getPendingCsr();
  if (!csr) return null;
  try {
    const leaf = new X509Certificate(splitPem(certPem)[0] ?? certPem);
    return leaf.checkPrivateKey(createPrivateKey(csr.keyPem)) ? csr.keyPem : null;
  } catch {
    return null;
  }
}

/**
 * Would installing `newPem` cut off agents that trust the certificate now
 * being served? An agent anchors the ROOT of the chain it was installed
 * against (or pins a self-signed leaf). If the new chain does not end in the
 * same root, every such agent refuses the server until it is reinstalled.
 */
function rootChangeText(curRoot: X509Certificate): string {
  return "Agents installed against the current certificate trust its root (" + curRoot.subject.replace(/\n/g, ", ") +
    "). The new certificate does not chain to it, so those agents will refuse the server until they are reinstalled from the Agents page. " +
    "Agents installed after this change trust the new root — and if it is the internal CA, later renewals from that CA need nothing on the endpoints.";
}

/**
 * The same question, asked BEFORE ordering a publicly trusted certificate:
 * a public chain never ends in the private root agents may hold, so the
 * answer is known without the certificate — and the operator decides before
 * a certificate authority is asked for one.
 */
export function rootChangeWarningForPublic(currentPem: string | null): string | null {
  if (!currentPem) return null;
  try {
    const cur = splitPem(currentPem).map((p) => new X509Certificate(p));
    const curRoot = cur[cur.length - 1];
    return curRoot && curRoot.subject === curRoot.issuer ? rootChangeText(curRoot) : null;
  } catch {
    return null;
  }
}

export function rootChangeWarning(currentPem: string | null, newPem: string): string | null {
  if (!currentPem) return null;
  try {
    const cur = splitPem(currentPem).map((p) => new X509Certificate(p));
    const next = splitPem(newPem).map((p) => new X509Certificate(p));
    if (cur.length === 0 || next.length === 0) return null;
    const root = (chain: X509Certificate[]) => chain[chain.length - 1];
    const curRoot = root(cur);
    // The current certificate's chain is a public one if its last element is
    // not self-issued — agents then verify against Node's CA list, and any
    // other publicly-trusted certificate keeps working.
    if (curRoot.subject !== curRoot.issuer) return null;
    const sameRoot = next.some((c) => c.fingerprint256 === curRoot.fingerprint256)
      || next.some((c) => c.checkIssued(curRoot) && c.verify(curRoot.publicKey));
    if (sameRoot) return null;
    return rootChangeText(curRoot);
  } catch {
    return null;
  }
}

// ── HTTPS from Let's Encrypt (or another ACME CA) ────────────────────────────

interface StoredAcme {
  directoryUrl: string;
  email: string;
  names: string[];
  accountKeyPem: string;
  accountUrl?: string;
  /** Leaf SHA-256 of the certificate this last INSTALLED. Renewal touches the
   *  served certificate only while it is still that one: installing any other
   *  certificate here (internal CA, CSR, paste) hands HTTPS back to it. */
  certSha256?: string;
  issuedAt?: string;
  lastAttemptAt?: string;
  lastError?: string;
  /** Renewal attempts that failed in a row — spaces the next one out. */
  failures?: number;
}

const ACME_PRESETS: Record<string, string> = {
  letsencrypt: LETS_ENCRYPT_DIRECTORY,
  "letsencrypt-staging": LETS_ENCRYPT_STAGING_DIRECTORY,
};
const EMAIL = /^[^\s@<>()",;:]+@[^\s@<>()",;:]+\.[^\s@<>()",;:]+$/;
const ACME_TOKEN = /^[A-Za-z0-9_-]{16,128}$/;

/** The directory for a preset name, or a custom https:// URL. */
export function acmeDirectoryUrl(directory: unknown, customUrl?: unknown): string {
  const preset = typeof directory === "string" ? directory : "letsencrypt";
  if (preset !== "custom") {
    const url = ACME_PRESETS[preset];
    if (!url) throw new CertificateError(`Unknown certificate authority "${preset.slice(0, 40)}"`);
    return url;
  }
  let u: URL;
  try { u = new URL(String(customUrl ?? "")); } catch { throw new CertificateError("The ACME directory must be a URL"); }
  if (u.protocol !== "https:") throw new CertificateError("The ACME directory must be an https:// URL");
  return u.toString();
}

/** Names Let's Encrypt can validate over HTTP-01: DNS names, no wildcards, no IPs. */
export function normaliseAcmeNames(input: unknown): string[] {
  const names = normaliseHostNames(input);
  for (const n of names) {
    if (isIP(n)) throw new CertificateError(`${n} is an IP address — a public certificate is issued for DNS names; remove it, or use the internal CA`);
    if (n.startsWith("*.")) throw new CertificateError(`${n} is a wildcard — that needs DNS validation, which ExSIEM does not do; name each host`);
  }
  return names;
}

// Challenge answers: in this process for the common case, and in the database
// so whichever node the CA's request lands on can answer it.
const _acmeAnswers = new Map<string, string>();
async function setChallenge(token: string, keyAuthorization: string | null): Promise<void> {
  if (keyAuthorization === null) _acmeAnswers.delete(token); else _acmeAnswers.set(token, keyAuthorization);
  const all = (await readSetting<Record<string, string>>(CERT_SETTING_KEYS.acmeChallenges)) ?? {};
  if (keyAuthorization === null) delete all[token]; else all[token] = keyAuthorization;
  await writeSetting(CERT_SETTING_KEYS.acmeChallenges, Object.keys(all).length ? all : null);
}

/** The answer to GET /.well-known/acme-challenge/<token>, or null. */
export async function acmeKeyAuthorization(token: string): Promise<string | null> {
  if (!ACME_TOKEN.test(token)) return null;
  const local = _acmeAnswers.get(token);
  if (local) return local;
  const all = await readSetting<Record<string, string>>(CERT_SETTING_KEYS.acmeChallenges);
  return all?.[token] ?? null;
}

async function acmeKeyAndCsr(names: string[]): Promise<{ keyPem: string; csrDer: Buffer }> {
  return withWorkDir(async (dir) => {
    await openssl(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-outform", "DER", "-out", "r.der",
      "-subj", `/CN=${subjectPart(names[0], "exsiem")}`, "-addext", `subjectAltName=${sanExtension(names)}`], dir);
    return { keyPem: await fs.readFile(join(dir, "k.pem"), "utf8"), csrDer: await fs.readFile(join(dir, "r.der")) };
  });
}

let _acmeBusy = false;

async function orderFromAcme(cfg: StoredAcme): Promise<{ certPem: string; keyPem: string; accountUrl: string }> {
  if (process.env.EXSIEM_OFFLINE === "true") {
    throw new CertificateError("This server is offline (EXSIEM_OFFLINE=true), so it cannot reach a certificate authority — use the internal CA", 409);
  }
  if (_acmeBusy) throw new CertificateError("A certificate is already being requested — wait for it to finish", 409);
  _acmeBusy = true;
  try {
    const { keyPem, csrDer } = await acmeKeyAndCsr(cfg.names);
    const r = await obtainCertificate({
      directoryUrl: cfg.directoryUrl, accountKeyPem: cfg.accountKeyPem, email: cfg.email || undefined, names: cfg.names, csrDer,
      publish: (t, k) => setChallenge(t, k), unpublish: (t) => setChallenge(t, null),
    });
    return { certPem: r.chainPem, keyPem, accountUrl: r.accountUrl };
  } catch (e: any) {
    if (e instanceof CertificateError) throw e;
    if (e instanceof AcmeError) throw new CertificateError(`The certificate authority refused: ${e.message}`, 502);
    throw e;
  } finally {
    _acmeBusy = false;
  }
}

/**
 * Get a certificate from an ACME CA for `hostnames`. Not installed here — the
 * route installs it the way every HTTPS option is installed, then calls
 * recordAcmeInstalled. The account key is kept (encrypted) and reused.
 */
export async function issueHttpsFromAcme(input: {
  hostnames: unknown; email?: unknown; directory?: unknown; directoryUrl?: unknown; agreeTos?: unknown;
}): Promise<{ certPem: string; keyPem: string; summary: CertSummary }> {
  if (input.agreeTos !== true) throw new CertificateError("Agree to the certificate authority's terms of service first");
  const names = normaliseAcmeNames(input.hostnames);
  const email = typeof input.email === "string" ? input.email.trim() : "";
  if (email && !EMAIL.test(email)) throw new CertificateError(`"${email.slice(0, 80)}" is not an email address`);
  const directoryUrl = acmeDirectoryUrl(input.directory, input.directoryUrl);
  const prior = await readSetting<StoredAcme>(CERT_SETTING_KEYS.acme);
  const reuse = prior && prior.directoryUrl === directoryUrl;
  const cfg: StoredAcme = {
    ...(reuse ? prior : {}),
    directoryUrl, email, names,
    accountKeyPem: reuse ? prior!.accountKeyPem : newAccountKeyPem(),
    lastAttemptAt: new Date().toISOString(),
  };
  try {
    const r = await orderFromAcme(cfg);
    await writeSetting(CERT_SETTING_KEYS.acme, { ...cfg, accountUrl: r.accountUrl, lastError: undefined } satisfies StoredAcme);
    return { certPem: r.certPem, keyPem: r.keyPem, summary: summarise(r.certPem) };
  } catch (e: any) {
    // Keep the account key even on failure: a retry reuses the account.
    await writeSetting(CERT_SETTING_KEYS.acme, { ...cfg, lastError: e?.message ?? String(e) } satisfies StoredAcme);
    throw e;
  }
}

/** The certificate just issued: once it is the one being served (installed
 *  now, or by the root command the screen shows), it is renewed. */
export async function recordAcmeInstalled(certPem: string): Promise<void> {
  const cfg = await readSetting<StoredAcme>(CERT_SETTING_KEYS.acme);
  if (!cfg) return;
  await writeSetting(CERT_SETTING_KEYS.acme, {
    ...cfg, certSha256: summarise(splitPem(certPem)[0] ?? certPem).sha256, issuedAt: new Date().toISOString(), lastError: undefined, failures: undefined,
  } satisfies StoredAcme);
}

/** Stop renewing. The installed certificate stays until it expires or is replaced. */
export async function stopAcme(): Promise<void> {
  await writeSetting(CERT_SETTING_KEYS.acme, null);
}

/** Renew when less than a third of the certificate's life is left (30 days of Let's Encrypt's 90). */
export function acmeRenewAt(leaf: { validFrom: string; validTo: string }): Date {
  const from = new Date(leaf.validFrom).getTime();
  const to = new Date(leaf.validTo).getTime();
  return new Date(to - Math.max((to - from) / 3, 86_400_000));
}

/** Is the certificate being served the one ACME last installed? */
function servedByAcme(cfg: StoredAcme, servedPem: string | null): X509Certificate | null {
  if (!servedPem || !cfg.certSha256) return null;
  try {
    const leaf = new X509Certificate(splitPem(servedPem)[0] ?? servedPem);
    return leaf.fingerprint256.replace(/:/g, "").toLowerCase() === cfg.certSha256 ? leaf : null;
  } catch { return null; }
}

export async function acmeStatus(servedPem: string | null, canInstall: boolean) {
  const cfg = await readSetting<StoredAcme>(CERT_SETTING_KEYS.acme);
  if (!cfg) return { configured: false as const };
  const leaf = servedByAcme(cfg, servedPem);
  return {
    configured: true as const,
    directoryUrl: cfg.directoryUrl,
    staging: cfg.directoryUrl === LETS_ENCRYPT_STAGING_DIRECTORY,
    email: cfg.email,
    names: cfg.names,
    issuedAt: cfg.issuedAt ?? null,
    lastAttemptAt: cfg.lastAttemptAt ?? null,
    lastError: cfg.lastError ?? null,
    /** False once another certificate replaced it — nothing is renewed then. */
    renewing: Boolean(leaf),
    renewsAt: leaf ? acmeRenewAt(leaf).toISOString() : null,
    /** Whether a renewal can go live without a person — see ACME_CANNOT_INSTALL. */
    installsAutomatically: canInstall,
  };
}

export const ACME_CANNOT_INSTALL =
  "Due for renewal, but this server cannot install a certificate by itself, so none was ordered. Run install.sh once with --enable-cert-ui (as root) and renewals install themselves; until then, renew from System → Certificates and run the command it shows.";

export function acmeBackoffMs(failures: number): number {
  return Math.min(2 ** Math.max(failures - 1, 0), 4) * 86_400_000;
}

export type AcmeRenewal = "not-configured" | "not-served" | "not-due" | "renewed" | "failed";

/**
 * Renew the served certificate if ACME installed it and a third of its life is
 * left. `install` writes it the way the routes do and says whether it landed.
 */
export async function renewAcmeIfDue(
  servedPem: string | null,
  installer: {
    /** Asked before ordering: a certificate that cannot be installed is not ordered. */
    canInstall(): Promise<boolean>;
    install(certPem: string, keyPem: string): Promise<{ written: boolean; problem?: string }>;
  },
  now = new Date(),
): Promise<AcmeRenewal> {
  const cfg = await readSetting<StoredAcme>(CERT_SETTING_KEYS.acme);
  if (!cfg) return "not-configured";
  const leaf = servedByAcme(cfg, servedPem);
  if (!leaf) return "not-served";
  if (now < acmeRenewAt(leaf)) return "not-due";
  // After a failure, wait 1, 2, then 4 days. A renewal that cannot be
  // installed would otherwise be ordered again every few hours, and Let's
  // Encrypt allows five certificates for the same names a week.
  if (cfg.failures && cfg.lastAttemptAt && now.getTime() - new Date(cfg.lastAttemptAt).getTime() < acmeBackoffMs(cfg.failures)) return "not-due";
  const attempt = { ...cfg, lastAttemptAt: now.toISOString() };
  try {
    if (!(await installer.canInstall())) {
      throw new CertificateError(ACME_CANNOT_INSTALL);
    }
    const r = await orderFromAcme(attempt);
    const done = await installer.install(r.certPem, r.keyPem);
    if (!done.written) throw new CertificateError(`Renewed, but the certificate could not be installed: ${done.problem ?? "unknown reason"}`);
    await writeSetting(CERT_SETTING_KEYS.acme, {
      ...attempt, accountUrl: r.accountUrl, certSha256: summarise(splitPem(r.certPem)[0]).sha256,
      issuedAt: now.toISOString(), lastError: undefined, failures: undefined,
    } satisfies StoredAcme);
    log.info(`HTTPS certificate renewed from ${new URL(cfg.directoryUrl).host} for ${cfg.names.join(", ")}`);
    return "renewed";
  } catch (e: any) {
    const msg = e?.message ?? String(e);
    await writeSetting(CERT_SETTING_KEYS.acme, { ...attempt, lastError: msg, failures: (cfg.failures ?? 0) + 1 } satisfies StoredAcme).catch(() => { /* reported below */ });
    log.warn(`HTTPS certificate renewal failed (will retry): ${msg}`);
    return "failed";
  }
}

// ── Code signing ─────────────────────────────────────────────────────────────

export interface SigningIdentity {
  source: StoredSigning["source"];
  pfx: Buffer;
  password: string;
  summary: CertSummary;
  /** Short and stable — names the signed caches, so changing the certificate
   *  re-signs instead of serving bytes signed by the old one. */
  id: string;
}

let _identity: { at: number; value: SigningIdentity | null } | null = null;
let _refresh: Promise<SigningIdentity | null> | null = null;

function toIdentity(s: StoredSigning): SigningIdentity {
  const summary = summarise(s.certPem);
  return { source: s.source, pfx: Buffer.from(s.pfxB64, "base64"), password: s.password, summary, id: summary.sha256.slice(0, 12) };
}

/** Load (or reload) the signing identity into memory. Cheap; called at start,
 *  after every change here, and once a minute so a second node in a cluster
 *  picks up a change made on the first. */
export async function refreshSigningIdentity(): Promise<SigningIdentity | null> {
  if (_refresh) return _refresh;
  _refresh = (async () => {
    try {
      const s = await readSetting<StoredSigning>(CERT_SETTING_KEYS.signing);
      _identity = { at: Date.now(), value: s ? toIdentity(s) : null };
    } catch (e: any) {
      // A database that is not up yet, or a field key that cannot decrypt the
      // row. Keep what we had; say why.
      log.warn(`code-signing identity not loaded: ${e?.message ?? String(e)}`);
      if (!_identity) _identity = { at: Date.now(), value: null };
    }
    return _identity!.value;
  })();
  try { return await _refresh; } finally { _refresh = null; }
}

/** The stored code-signing certificate, or null when none is set. Unlike
 *  refreshSigningIdentity — which keeps signing with what it had — this throws
 *  when the row cannot be read, so the expiry check reports "cannot tell"
 *  instead of "no certificate". */
export async function getCodeSigningSummary(): Promise<{ source: StoredSigning["source"]; summary: CertSummary } | null> {
  const s = await readSetting<StoredSigning>(CERT_SETTING_KEYS.signing);
  return s ? { source: s.source, summary: summarise(s.certPem) } : null;
}

/** What is loaded now, without waiting. */
export function currentSigningIdentity(): SigningIdentity | null {
  return _identity?.value ?? null;
}

let _timer: NodeJS.Timeout | null = null;
export function startSigningIdentityRefresh(): void {
  if (_timer) return;
  void refreshSigningIdentity();
  _timer = setInterval(() => { void refreshSigningIdentity(); }, 60_000);
  _timer.unref?.();
}

async function packPfx(dir: string, certPem: string, keyPem: string, chainPem: string): Promise<{ pfxB64: string; password: string }> {
  const password = randomBytes(24).toString("base64url");
  await fs.writeFile(join(dir, "pk.crt"), certPem, { mode: 0o600 });
  await fs.writeFile(join(dir, "pk.key"), keyPem, { mode: 0o600 });
  await fs.writeFile(join(dir, "pk.chain"), chainPem || "", { mode: 0o600 });
  await fs.writeFile(join(dir, "pk.pass"), password, { mode: 0o600 });
  await openssl(["pkcs12", "-export", "-inkey", "pk.key", "-in", "pk.crt",
    ...(chainPem.trim() ? ["-certfile", "pk.chain"] : []),
    "-name", "ExSIEM code signing", "-passout", "file:pk.pass", "-out", "pk.pfx"], dir);
  return { pfxB64: (await fs.readFile(join(dir, "pk.pfx"))).toString("base64"), password };
}

async function saveSigning(s: StoredSigning): Promise<CertSummary> {
  await writeSetting(CERT_SETTING_KEYS.signing, s);
  await refreshSigningIdentity();
  return summarise(s.certPem);
}

export async function issueCodeSigningFromCa(organisation?: string): Promise<CertSummary> {
  const org = subjectPart(organisation ?? "", "ExSIEM");
  const r = await issueFromCa("codeSigning", `/O=${org}/CN=${org} Agent Publisher`);
  const packed = await withWorkDir((dir) => packPfx(dir, r.certPem, r.keyPem, r.caPem));
  return saveSigning({ source: "internal-ca", ...packed, certPem: r.certPem, chainPem: r.caPem, createdAt: new Date().toISOString() });
}

/** Check a certificate is fit to sign code with, before it is stored. */
export function codeSigningProblems(certPem: string): string[] {
  const c = new X509Certificate(certPem);
  const problems: string[] = [];
  if (c.ca) problems.push("This is a CA certificate. Upload the code-signing certificate it issued, not the CA itself.");
  const eku = c.keyUsage;
  if (Array.isArray(eku) && !eku.includes(CODE_SIGNING_EKU)) {
    problems.push("This certificate is not for code signing (its Extended Key Usage does not include Code Signing). Windows rejects signatures made with it.");
  }
  if (new Date(c.validTo).getTime() < Date.now()) problems.push(`This certificate expired on ${new Date(c.validTo).toISOString().slice(0, 10)}.`);
  if (new Date(c.validFrom).getTime() > Date.now() + 5 * 60_000) problems.push("This certificate is not valid yet.");
  return problems;
}

/**
 * Accept a PFX (PKCS#12) the operator exported from their CA. Unpacked with
 * openssl — retrying with -legacy, because Windows' "Export with private key"
 * still produces RC2/3DES files that OpenSSL 3 refuses by default — checked,
 * and re-packed with a password this server generates.
 */
export async function uploadCodeSigningPfx(pfx: Buffer, password: string): Promise<CertSummary> {
  if (!pfx.length) throw new CertificateError("The PFX file is empty");
  if (pfx.length > 256 * 1024) throw new CertificateError("That is not a code-signing PFX (larger than 256 KB)");
  const unpacked = await withWorkDir(async (dir) => {
    await fs.writeFile(join(dir, "in.pfx"), pfx, { mode: 0o600 });
    await fs.writeFile(join(dir, "in.pass"), password ?? "", { mode: 0o600 });
    const run = async (legacy: boolean, extra: string[]) =>
      openssl(["pkcs12", ...(legacy ? ["-legacy"] : []), "-in", "in.pfx", "-passin", "file:in.pass", ...extra], dir);
    let legacy = false;
    try { await run(false, ["-nokeys", "-clcerts"]); } catch { legacy = true; }
    let leafOut: string, keyOut: string, caOut: string;
    try {
      leafOut = await run(legacy, ["-nokeys", "-clcerts"]);
      keyOut = await run(legacy, ["-nocerts", "-nodes"]);
      caOut = await run(legacy, ["-nokeys", "-cacerts"]).catch(() => "");
    } catch {
      throw new CertificateError("Could not open the PFX — the password is wrong, or the file is not a PKCS#12 (.pfx/.p12) export");
    }
    const leaf = splitPem(leafOut)[0];
    const key = keyOut.match(/-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----/)?.[0];
    if (!leaf) throw new CertificateError("The PFX holds no certificate");
    if (!key) throw new CertificateError("The PFX holds no private key — export it again with \"Yes, export the private key\"");
    if (!new X509Certificate(leaf).checkPrivateKey(createPrivateKey(key))) {
      throw new CertificateError("The private key in the PFX does not belong to its certificate");
    }
    return { leaf, key: key + "\n", chain: splitPem(caOut).join("") };
  });
  const problems = codeSigningProblems(unpacked.leaf);
  if (problems.length) throw new CertificateError(problems.join(" "));
  const packed = await withWorkDir((dir) => packPfx(dir, unpacked.leaf, unpacked.key, unpacked.chain));
  return saveSigning({ source: "uploaded", ...packed, certPem: unpacked.leaf, chainPem: unpacked.chain, createdAt: new Date().toISOString() });
}

export async function removeCodeSigning(): Promise<void> {
  await writeSetting(CERT_SETTING_KEYS.signing, null);
  await refreshSigningIdentity();
}

/** An RFC 3161 timestamp server, when the operator named one. Without it a
 *  signature stops validating when the signing certificate expires; with it,
 *  signing needs that server to be reachable. */
export function timestampUrl(): string | undefined {
  const v = (process.env.EXSIEM_CODE_SIGNING_TIMESTAMP_URL ?? "").trim();
  if (!v) return undefined;
  try {
    const u = new URL(v);
    return u.protocol === "http:" || u.protocol === "https:" ? u.toString() : undefined;
  } catch { return undefined; }
}

export interface SigningState {
  configured: boolean;
  /** Configured AND osslsigncode is installed: installers come out signed. */
  active: boolean;
  reason?: string;
}

export function signingState(): SigningState {
  const id = currentSigningIdentity();
  if (!id) return { configured: false, active: false, reason: "No code-signing certificate is configured — installers are served unsigned." };
  if (!certificateTools().osslsigncode) {
    return { configured: true, active: false, reason: "osslsigncode is not installed on the ExSIEM server (apt install osslsigncode), so installers cannot be signed. Downloads are refused until it is, rather than served unsigned." };
  }
  if (id.summary.daysLeft < 0) return { configured: true, active: false, reason: "The code-signing certificate has expired. Issue or upload a new one." };
  return { configured: true, active: true };
}

/**
 * Authenticode-sign an MSI or EXE with the configured certificate. A signature
 * already on the file (the CI one on the generic MSI) is REPLACED — osslsigncode
 * nests only when told to (-nest) — so the result carries exactly one: the
 * operator's. Measured, and held by the gate.
 *
 * Returns the input unchanged when no certificate is configured. When one IS
 * configured and signing fails, it throws: an operator who set up signing and
 * pushes these files by policy must not receive unsigned bytes silently.
 */
export async function signInstaller(body: Buffer, kind: "msi" | "exe"): Promise<{ body: Buffer; signed: boolean }> {
  const id = currentSigningIdentity();
  if (!id) return { body, signed: false };
  const state = signingState();
  if (!state.active) throw new CertificateError(state.reason ?? "Code signing is not available", 503);
  const signed = await withWorkDir(async (dir) => {
    const input = join(dir, `in.${kind}`);
    const out = join(dir, `out.${kind}`);
    await fs.writeFile(input, body, { mode: 0o600 });
    await fs.writeFile(join(dir, "id.pfx"), id.pfx, { mode: 0o600 });
    await fs.writeFile(join(dir, "id.pass"), id.password, { mode: 0o600 });
    const ts = timestampUrl();
    try {
      await pexecFile("osslsigncode", [
        "sign", "-pkcs12", join(dir, "id.pfx"), "-readpass", join(dir, "id.pass"),
        "-n", "ExSIEM Agent", "-h", "sha256",
        ...(ts ? ["-ts", ts] : []),
        "-in", input, "-out", out,
      ], { timeout: 120_000, maxBuffer: 4 * 1024 * 1024 });
    } catch (e: any) {
      const detail = String(e?.stderr || e?.stdout || e?.message || e).split("\n").filter(Boolean).slice(-2).join(" ").slice(0, 300);
      throw new CertificateError(`Signing the ${kind.toUpperCase()} failed${ts ? ` (timestamp server ${new URL(ts).host})` : ""}: ${detail}`, 503);
    }
    return fs.readFile(out);
  });
  return { body: signed, signed: true };
}

/**
 * The generic MSI, signed, cached beside the source and keyed by BOTH the
 * source file and the signing certificate — a new package or a new
 * certificate produces a new file instead of serving the old signature.
 */
export async function signedCopyOf(sourcePath: string, cacheDir: string, kind: "msi" | "exe"): Promise<string> {
  const id = currentSigningIdentity();
  if (!id) return sourcePath;
  const st = statSync(sourcePath);
  const key = createHash("sha256").update(`${sourcePath}\0${st.size}\0${st.mtimeMs}\0${id.id}`).digest("hex").slice(0, 16);
  const dest = join(cacheDir, `signed-${key}.${kind}`);
  if (existsSync(dest)) return dest;
  const { body } = await signInstaller(readFileSync(sourcePath), kind);
  mkdirSync(cacheDir, { recursive: true });
  const tmp = `${dest}.${process.pid}.part`;
  writeFileSync(tmp, body);
  renameSync(tmp, dest);
  return dest;
}

// ── Status ───────────────────────────────────────────────────────────────────

export async function certificatesStatus(requestHost?: string) {
  const [ca, csr] = await Promise.all([getInternalCa(), getPendingCsr()]);
  await refreshSigningIdentity();
  const id = currentSigningIdentity();
  const tools = certificateTools();
  return {
    tools,
    internalCa: ca ? { present: true, ...summarise(ca.certPem), createdAt: ca.createdAt } : { present: false },
    pendingCsr: csr ? { csrPem: csr.csrPem, names: csr.names, createdAt: csr.createdAt } : null,
    codeSigning: id
      ? { ...signingState(), source: id.source, ...id.summary, timestampUrl: timestampUrl() ?? null }
      : { ...signingState(), timestampUrl: timestampUrl() ?? null },
    suggestedHostnames: suggestedHostNames(requestHost),
  };
}

/** The content types of the two Windows installers this server signs. Literal
 *  here (agentMsi.ts and agentExe.ts own them) to keep this module free of the
 *  installer generator; the gate holds the three in step. */
export const SIGNABLE_CONTENT_TYPES: Record<string, "msi" | "exe"> = {
  "application/x-msi": "msi",
  "application/vnd.microsoft.portable-executable": "exe",
};

/**
 * Sign an installer on its way out of a download route, when it is a Windows
 * one and a code-signing certificate is configured. Everything else — the
 * PowerShell script, the shell installers — passes through untouched.
 */
export async function signServedInstaller<T extends { contentType: string; body: Buffer | string }>(installer: T): Promise<T & { signed: boolean }> {
  const kind = SIGNABLE_CONTENT_TYPES[installer.contentType];
  if (!kind || !Buffer.isBuffer(installer.body)) return { ...installer, signed: false };
  const { body, signed } = await signInstaller(installer.body, kind);
  return { ...installer, body, signed };
}
