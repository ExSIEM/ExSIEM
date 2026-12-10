/**
 * TLS certificate management — make replacing the server cert a 30-second job
 * instead of an SSH-and-edit-nginx ordeal.
 *
 *  - validateCertKey(): instant feedback — parses the PEM, confirms the private
 *    key matches the cert, and surfaces subject/SANs/issuer/expiry. This is the
 *    part that normally takes trial-and-error.
 *  - installCert(): writes the validated cert+key to the paths nginx serves
 *    (the install.sh defaults, overridable via SSL_CERT_PATH/SSL_KEY_PATH),
 *    backing up the old ones, then reloads nginx. If the app lacks permission
 *    (it usually runs as a non-root service user), it stages the files in a
 *    writable dir and returns ONE copy-paste command to finish as root.
 *
 * #StumpIndustriesLLC;)
 */
import { X509Certificate, createPrivateKey } from "crypto";
import { constants as fsConstants, promises as fs } from "fs";
import { dirname, join } from "path";
import { exec } from "child_process";
import { promisify } from "util";
import { createChildLogger } from "./logger";

const pexec = promisify(exec);
const log = createChildLogger("tls-cert");

export function resolveCertPaths(): { certPath: string; keyPath: string } {
  return {
    certPath: process.env.SSL_CERT_PATH || "/etc/exsiem/tls/server.crt",
    keyPath: process.env.SSL_KEY_PATH || "/etc/exsiem/tls/server.key",
  };
}

export interface CertInfo {
  subject: string;
  issuer: string;
  sans: string[];
  validFrom: string;
  validTo: string;
  daysLeft: number;
  expired: boolean;
  selfSigned: boolean;
}

function parseCert(pem: string): { x509: X509Certificate; info: CertInfo } {
  const x509 = new X509Certificate(pem);
  const validTo = new Date(x509.validTo);
  const validFrom = new Date(x509.validFrom);
  const daysLeft = Math.floor((validTo.getTime() - Date.now()) / 86_400_000);
  const sans = (x509.subjectAltName || "")
    .split(",")
    .map((s) => s.trim().replace(/^DNS:/i, ""))
    .filter(Boolean);
  return {
    x509,
    info: {
      subject: x509.subject,
      issuer: x509.issuer,
      sans,
      validFrom: validFrom.toISOString(),
      validTo: validTo.toISOString(),
      daysLeft,
      expired: daysLeft < 0,
      selfSigned: x509.subject === x509.issuer,
    },
  };
}

export interface ValidateResult { valid: boolean; keyMatches: boolean; info?: CertInfo; errors: string[]; warnings: string[] }

/** Parse + verify a cert/key pair. No side effects. */
export function validateCertKey(certPem: string, keyPem: string): ValidateResult {
  const errors: string[] = [];
  const warnings: string[] = [];
  let info: CertInfo | undefined;
  let x509: X509Certificate | undefined;

  try {
    const r = parseCert(certPem);
    x509 = r.x509;
    info = r.info;
  } catch (e: any) {
    errors.push(`Certificate is not valid PEM: ${e?.message ?? String(e)}`);
  }

  let keyMatches = false;
  if (x509) {
    try {
      keyMatches = x509.checkPrivateKey(createPrivateKey(keyPem));
      if (!keyMatches) errors.push("The private key does not match this certificate.");
    } catch (e: any) {
      errors.push(`Private key is not valid PEM: ${e?.message ?? String(e)}`);
    }
  }

  if (info?.expired) warnings.push(`Certificate has already expired (${new Date(info.validTo).toLocaleDateString()}).`);
  else if (info && info.daysLeft <= 14) warnings.push(`Certificate expires in ${info.daysLeft} day(s).`);
  if (info?.selfSigned) warnings.push("Certificate is self-signed — browsers will warn unless it's trusted.");

  return { valid: errors.length === 0, keyMatches, info, errors, warnings };
}

export interface InstallResult {
  validated: boolean;
  written: boolean;
  reloaded: boolean;
  certPath: string;
  keyPath: string;
  errors: string[];
  warnings: string[];
  manualCommand?: string;
  reloadOutput?: string;
}

/** Validate, write to the nginx cert paths, reload. Falls back to a copy-paste command. */
export async function installCert(certPem: string, keyPem: string): Promise<InstallResult> {
  const { certPath, keyPath } = resolveCertPaths();
  const v = validateCertKey(certPem, keyPem);
  if (!v.valid) {
    return { validated: false, written: false, reloaded: false, certPath, keyPath, errors: v.errors, warnings: v.warnings };
  }
  if (v.info?.expired) {
    return { validated: true, written: false, reloaded: false, certPath, keyPath, errors: ["Refusing to install an already-expired certificate."], warnings: v.warnings };
  }

  // Always stage the validated PEMs somewhere the app can write, so the manual
  // fallback command references real files.
  const stageDir = join(process.cwd(), "tls-staging");
  const stageCert = join(stageDir, "server.crt");
  const stageKey = join(stageDir, "server.key");
  try {
    await fs.mkdir(stageDir, { recursive: true });
    await fs.writeFile(stageCert, certPem, { mode: 0o644 });
    await fs.writeFile(stageKey, keyPem, { mode: 0o600 });
  } catch (e: any) {
    log.warn(`staging write failed: ${e?.message ?? String(e)}`);
  }
  const manualCommand =
    `sudo install -m 0644 ${stageCert} ${certPath} && ` +
    `sudo install -m 0600 ${stageKey} ${keyPath} && ` +
    `(sudo systemctl reload nginx || sudo nginx -s reload)`;

  // Try to write directly to the live paths (works if the app runs privileged
  // or the paths are app-writable).
  let written = false;
  try {
    await fs.mkdir(dirname(certPath), { recursive: true }).catch(() => {});
    await fs.copyFile(certPath, certPath + ".bak").catch(() => {});
    await fs.copyFile(keyPath, keyPath + ".bak").catch(() => {});
    await fs.writeFile(certPath + ".tmp", certPem, { mode: 0o644 });
    await fs.writeFile(keyPath + ".tmp", keyPem, { mode: 0o600 });
    await fs.rename(certPath + ".tmp", certPath);
    await fs.rename(keyPath + ".tmp", keyPath);
    written = true;
  } catch {
    // Direct write failed (the usual case — the service runs as a non-root
    // user). Try the fixed, root-owned helper that `install.sh --enable-cert-ui`
    // installs: it copies the staged files into place and reloads nginx. The
    // sudoers entry permits ONLY this one command.
    try {
      // NoNewPrivileges on the unit means sudo can never succeed from here; the
      // installer's path unit watches for this marker and writes apply.result.
      const out = await applyViaPathUnit(stageDir);
      return { validated: true, written: true, reloaded: true, certPath, keyPath, errors: [], warnings: v.warnings, reloadOutput: out };
    } catch (e: any) {
      return {
        validated: true, written: false, reloaded: false, certPath, keyPath,
        errors: ["Couldn't apply the certificate automatically (the service runs as a non-root user). Re-run install.sh with --enable-cert-ui for one-click installs, or run the command below once as root."],
        warnings: v.warnings, manualCommand,
      };
    }
  }

  // Direct write worked — reload nginx so the new cert takes effect.
  let reloaded = false;
  let reloadOutput = "";
  for (const cmd of ["systemctl reload nginx", "nginx -s reload"]) {
    try {
      const { stdout, stderr } = await pexec(cmd, { timeout: 10_000 });
      reloaded = true;
      reloadOutput = (stdout || stderr || "").trim();
      break;
    } catch (e: any) {
      reloadOutput = (e?.message ?? String(e)).trim();
    }
  }

  return {
    validated: true, written, reloaded, certPath, keyPath, errors: [], warnings: v.warnings,
    reloadOutput,
    manualCommand: reloaded ? undefined : "sudo systemctl reload nginx || sudo nginx -s reload",
  };
}

/**
 * Can installCert put a certificate live without a person running a command?
 * Yes when this process can write both paths, or when install.sh
 * --enable-cert-ui set up the root-owned helper (its state directory exists).
 * Automatic renewal asks first, so it never orders a certificate it then
 * cannot install.
 */
export async function canInstallAutomatically(): Promise<boolean> {
  const { certPath, keyPath } = resolveCertPaths();
  const writable = async (p: string) => {
    try { await fs.access(p, fsConstants.W_OK); return true; }
    catch (e: any) {
      if (e?.code !== "ENOENT") return false;
      try { await fs.access(dirname(p), fsConstants.W_OK); return true; } catch { return false; }
    }
  };
  if ((await writable(certPath)) && (await writable(keyPath))) return true;
  try { await fs.access(CERT_HELPER_STATE_DIR); return true; } catch { return false; }
}

/** Current installed certificate info (from the resolved cert path). */
export async function getInstalledCert(): Promise<{ configured: boolean; path: string; info?: CertInfo; error?: string }> {
  const { certPath } = resolveCertPaths();
  try {
    const pem = await fs.readFile(certPath, "utf8");
    return { configured: true, path: certPath, info: parseCert(pem).info };
  } catch (e: any) {
    return { configured: false, path: certPath, error: e?.code === "ENOENT" ? "No certificate installed at this path yet." : (e?.message ?? String(e)) };
  }
}

// install.sh --enable-cert-ui creates this root-owned, mode-0750 directory
// (group = the service user) for the path unit's OUTPUT only. apply.result
// and apply.log never live in tls-staging (service-user owned — see
// install.sh's setup_cert_ui for why root writing/chowning there would be a
// symlink-follow privilege escalation): this app can read here but not
// create or replace entries, so it can never steer what the root unit writes.
const CERT_HELPER_STATE_DIR = "/var/lib/exsiem-cert-helper";

/**
 * Ask the root-owned exsiem-apply-cert path unit to apply the staged cert.
 * Writes apply.request into the staging dir (the correct, app-writable
 * trigger direction), then waits for apply.result ("OK" or "ERR <code>")
 * which the unit writes into CERT_HELPER_STATE_DIR and chowns readable by
 * the service user.
 */
async function applyViaPathUnit(stageDir: string): Promise<string> {
  const request = join(stageDir, "apply.request");
  const result = join(CERT_HELPER_STATE_DIR, "apply.result");
  const logFile = join(CERT_HELPER_STATE_DIR, "apply.log");
  await fs.rm(result, { force: true }).catch(() => {});
  await fs.writeFile(request, `${new Date().toISOString()}\n`, { mode: 0o600 });
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 500));
    let verdict: string;
    try { verdict = (await fs.readFile(result, "utf8")).trim(); }
    catch (e: any) { if (e?.code === "ENOENT") continue; throw e; }
    const out = await fs.readFile(logFile, "utf8").catch(() => "");
    if (verdict === "OK") return out.trim();
    throw new Error(`cert helper failed (${verdict}): ${out.trim().slice(-500)}`);
  }
  await fs.rm(request, { force: true }).catch(() => {});
  throw new Error("timed out waiting for exsiem-apply-cert.path (is the unit enabled? re-run install.sh --enable-cert-ui)");
}
