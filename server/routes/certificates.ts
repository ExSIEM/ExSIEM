/**
 * Certificates routes — System → Certificates (server/certificates.ts).
 *
 * Superadmin only, every one of them, reads included: the HTTPS certificate,
 * the internal CA and the code-signing certificate belong to the whole
 * deployment, and the same guard already protects /api/system/tls-certificate.
 * Every change is audit-logged. No route ever returns a private key.
 */
import type { Express } from "express";
import { readFile } from "fs/promises";
import { isAuthenticated } from "../auth";
import { requireSuperAdmin } from "../rbac";
import { SecurityEvents, apiLimiter, auditLog } from "../security";
import { createChildLogger } from "../logger";
import { asyncHandler } from "../lib/asyncHandler";
import { canInstallAutomatically, getInstalledCert, installCert, resolveCertPaths, validateCertKey } from "../tlsCert";
import {
  CertificateError, acmeKeyAuthorization, acmeStatus, certificatesStatus, createHttpsCsr, createInternalCa, discardPendingCsr,
  getInternalCa, issueCodeSigningFromCa, issueHttpsFromAcme, issueHttpsFromCa, pendingKeyFor, recordAcmeInstalled,
  removeCodeSigning, renewAcmeIfDue, rootChangeWarning, rootChangeWarningForPublic, startSigningIdentityRefresh, stopAcme,
  uploadCodeSigningPfx,
} from "../certificates";

const routeLog = createChildLogger("routes:certificates");

function fail(res: any, where: string, e: any) {
  if (e instanceof CertificateError) return res.status(e.status).json({ error: e.message });
  routeLog.error(`${where} failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
  return res.status(500).json({ error: `${where} failed` });
}

async function currentCertPem(): Promise<string | null> {
  try { return await readFile(resolveCertPaths().certPath, "utf8"); } catch { return null; }
}

/**
 * Install a validated cert+key — the one path every HTTPS option ends in. A
 * change of root that would cut off installed agents needs confirming first.
 * Answers the request itself; returns whether the certificate was written.
 */
async function installHttps(req: any, res: any, certPem: string, keyPem: string, how: string): Promise<boolean> {
  const v = validateCertKey(certPem, keyPem);
  if (!v.valid) { res.status(400).json({ error: v.errors.join(" "), errors: v.errors, warnings: v.warnings }); return false; }
  const warning = rootChangeWarning(await currentCertPem(), certPem);
  if (warning && req.body?.confirmRootChange !== true) {
    // 200, not an error: nothing failed — the operator has a decision to make.
    res.json({ needsConfirmation: true, warning });
    return false;
  }
  const result = await installCert(certPem, keyPem);
  auditLog(SecurityEvents.CONFIGURATION_CHANGE, {
    action: "tls_certificate_install", how, written: result.written, reloaded: result.reloaded, rootChanged: Boolean(warning),
  }, req);
  res.json({ ...result, info: v.info });
  return result.written;
}

/**
 * Renew a Let's Encrypt certificate a third of the way before it expires.
 * Checked every six hours (and shortly after start); a certificate installed
 * any other way is left alone (certificates.renewAcmeIfDue).
 */
let _renewTimer: NodeJS.Timeout | null = null;
function startAcmeRenewal(): void {
  if (_renewTimer) return;
  const tick = async () => {
    try {
      const outcome = await renewAcmeIfDue(await currentCertPem(), {
        canInstall: canInstallAutomatically,
        install: async (certPem, keyPem) => {
          const r = await installCert(certPem, keyPem);
          const problem = [...r.errors, r.manualCommand ? `run once as root: ${r.manualCommand}` : ""].filter(Boolean).join(" ");
          return { written: r.written, problem };
        },
      });
      if (outcome === "renewed") auditLog(SecurityEvents.CONFIGURATION_CHANGE, { action: "tls_certificate_renewed", how: "acme" });
    } catch (e: any) {
      routeLog.warn(`HTTPS renewal check failed: ${e?.message ?? String(e)}`);
    }
  };
  setTimeout(() => void tick(), 2 * 60_000).unref();
  _renewTimer = setInterval(() => void tick(), 6 * 60 * 60_000);
  _renewTimer.unref();
}

export function registerCertificateRoutes(app: Express): void {
  startSigningIdentityRefresh();
  startAcmeRenewal();

  // ── ACME HTTP-01 challenge answers ─────────────────────────────────────────
  // Unauthenticated by necessity: the certificate authority fetches it. It
  // answers only a token this server published while an order is open, with
  // that token's key authorization (token + account-key thumbprint — public by
  // design, RFC 8555 §8.3), and 404 for anything else.
  app.get("/.well-known/acme-challenge/:token", apiLimiter, asyncHandler(async (req: any, res) => {
    try {
      const answer = await acmeKeyAuthorization(String(req.params.token ?? ""));
      if (!answer) return res.status(404).type("text/plain").send("not found");
      res.type("text/plain").send(answer);
    } catch (e) { fail(res, "Answering the certificate authority", e); }
  }));

  app.get("/api/certificates", apiLimiter, isAuthenticated, requireSuperAdmin, asyncHandler(async (req: any, res) => {
    try {
      const [status, https, acme] = await Promise.all([certificatesStatus(req.hostname), getInstalledCert(), Promise.all([currentCertPem(), canInstallAutomatically()]).then(([pem, can]) => acmeStatus(pem, can))]);
      res.json({ ...status, https, acme });
    } catch (e) { fail(res, "Reading certificates", e); }
  }));

  // ── Internal CA ────────────────────────────────────────────────────────────
  app.post("/api/certificates/internal-ca", apiLimiter, isAuthenticated, requireSuperAdmin, asyncHandler(async (req: any, res) => {
    try {
      const replace = req.body?.replace === true;
      const ca = await createInternalCa({ organisation: req.body?.organisation, replace });
      auditLog(SecurityEvents.CONFIGURATION_CHANGE, { action: "internal_ca_created", replaced: replace, sha256: ca.sha256 }, req);
      res.status(201).json({ success: true, ca });
    } catch (e) { fail(res, "Creating the internal CA", e); }
  }));

  // The CA CERTIFICATE (public) for Group Policy, Intune or Import-Certificate.
  app.get("/api/certificates/internal-ca.crt", apiLimiter, isAuthenticated, requireSuperAdmin, asyncHandler(async (_req: any, res) => {
    try {
      const ca = await getInternalCa();
      // 409, not 404: the route exists; the deployment has no CA yet.
      if (!ca) return res.status(409).json({ error: "No internal CA has been created yet — create it first" });
      res.setHeader("Content-Type", "application/x-x509-ca-cert");
      res.setHeader("Content-Disposition", 'attachment; filename="exsiem-internal-ca.crt"');
      res.send(ca.certPem);
    } catch (e) { fail(res, "Downloading the CA certificate", e); }
  }));

  // ── HTTPS ──────────────────────────────────────────────────────────────────
  app.post("/api/certificates/https/issue", apiLimiter, isAuthenticated, requireSuperAdmin, asyncHandler(async (req: any, res) => {
    try {
      const r = await issueHttpsFromCa(req.body?.hostnames);
      await installHttps(req, res, r.certPem, r.keyPem, "internal-ca");
    } catch (e) { fail(res, "Issuing the HTTPS certificate", e); }
  }));

  // A publicly trusted certificate from Let's Encrypt (or another ACME CA),
  // renewed automatically while it is the one being served.
  app.post("/api/certificates/https/acme", apiLimiter, isAuthenticated, requireSuperAdmin, asyncHandler(async (req: any, res) => {
    try {
      // Asked before ordering: the CA is not asked for a certificate the
      // operator then declines to install.
      const warning = rootChangeWarningForPublic(await currentCertPem());
      if (warning && req.body?.confirmRootChange !== true) return res.json({ needsConfirmation: true, warning });
      const r = await issueHttpsFromAcme({
        hostnames: req.body?.hostnames, email: req.body?.email, directory: req.body?.directory,
        directoryUrl: req.body?.directoryUrl, agreeTos: req.body?.agreeTos,
      });
      auditLog(SecurityEvents.CONFIGURATION_CHANGE, { action: "tls_certificate_issued", how: "acme", names: r.summary.names, issuer: r.summary.issuer }, req);
      await recordAcmeInstalled(r.certPem);
      await installHttps(req, res, r.certPem, r.keyPem, "acme");
    } catch (e) { fail(res, "Getting a certificate from the certificate authority", e); }
  }));

  app.delete("/api/certificates/https/acme", apiLimiter, isAuthenticated, requireSuperAdmin, asyncHandler(async (req: any, res) => {
    try {
      await stopAcme();
      auditLog(SecurityEvents.CONFIGURATION_CHANGE, { action: "tls_acme_stopped" }, req);
      res.json({ success: true });
    } catch (e) { fail(res, "Stopping renewal", e); }
  }));

  app.post("/api/certificates/https/csr", apiLimiter, isAuthenticated, requireSuperAdmin, asyncHandler(async (req: any, res) => {
    try {
      const r = await createHttpsCsr({ hostnames: req.body?.hostnames, organisation: req.body?.organisation });
      auditLog(SecurityEvents.CONFIGURATION_CHANGE, { action: "tls_csr_created", names: r.names }, req);
      res.status(201).json(r);
    } catch (e) { fail(res, "Creating the signing request", e); }
  }));

  app.delete("/api/certificates/https/csr", apiLimiter, isAuthenticated, requireSuperAdmin, asyncHandler(async (req: any, res) => {
    try {
      await discardPendingCsr();
      auditLog(SecurityEvents.CONFIGURATION_CHANGE, { action: "tls_csr_discarded" }, req);
      res.json({ success: true });
    } catch (e) { fail(res, "Discarding the signing request", e); }
  }));

  // A certificate (chain) and key pasted by the operator — or just the
  // certificate, when it was signed from this server's pending request.
  app.post("/api/certificates/https/install", apiLimiter, isAuthenticated, requireSuperAdmin, asyncHandler(async (req: any, res) => {
    try {
      const cert = typeof req.body?.cert === "string" ? req.body.cert.trim() + "\n" : "";
      let key = typeof req.body?.key === "string" ? req.body.key.trim() : "";
      if (!cert.trim()) return res.status(400).json({ error: "Paste the certificate (PEM)." });
      let fromCsr = false;
      if (!key) {
        const pending = await pendingKeyFor(cert);
        if (!pending) {
          return res.status(400).json({ error: "Paste the private key too — this certificate was not signed from this server's pending request." });
        }
        key = pending;
        fromCsr = true;
      }
      const installed = await installHttps(req, res, cert, key.trim() + "\n", fromCsr ? "csr" : "pasted");
      // The pending key is now in nginx's key file; keeping a second copy
      // would only be one more place it could leak from.
      if (fromCsr && installed) await discardPendingCsr();
    } catch (e) { fail(res, "Installing the HTTPS certificate", e); }
  }));

  // ── Code signing ───────────────────────────────────────────────────────────
  app.post("/api/certificates/code-signing/issue", apiLimiter, isAuthenticated, requireSuperAdmin, asyncHandler(async (req: any, res) => {
    try {
      const cert = await issueCodeSigningFromCa(req.body?.organisation);
      auditLog(SecurityEvents.CONFIGURATION_CHANGE, { action: "code_signing_certificate_set", source: "internal-ca", sha256: cert.sha256 }, req);
      res.status(201).json({ success: true, certificate: cert });
    } catch (e) { fail(res, "Issuing the code-signing certificate", e); }
  }));

  app.post("/api/certificates/code-signing/upload", apiLimiter, isAuthenticated, requireSuperAdmin, asyncHandler(async (req: any, res) => {
    try {
      const b64 = typeof req.body?.pfxBase64 === "string" ? req.body.pfxBase64.replace(/^data:[^,]*,/, "").replace(/\s+/g, "") : "";
      if (!b64 || !/^[A-Za-z0-9+/]+=*$/.test(b64)) return res.status(400).json({ error: "Choose a .pfx or .p12 file." });
      const password = typeof req.body?.password === "string" ? req.body.password : "";
      const cert = await uploadCodeSigningPfx(Buffer.from(b64, "base64"), password);
      auditLog(SecurityEvents.CONFIGURATION_CHANGE, { action: "code_signing_certificate_set", source: "uploaded", sha256: cert.sha256 }, req);
      res.status(201).json({ success: true, certificate: cert });
    } catch (e) { fail(res, "Uploading the code-signing certificate", e); }
  }));

  app.delete("/api/certificates/code-signing", apiLimiter, isAuthenticated, requireSuperAdmin, asyncHandler(async (req: any, res) => {
    try {
      await removeCodeSigning();
      auditLog(SecurityEvents.CONFIGURATION_CHANGE, { action: "code_signing_certificate_removed" }, req);
      res.json({ success: true });
    } catch (e) { fail(res, "Removing the code-signing certificate", e); }
  }));
}
