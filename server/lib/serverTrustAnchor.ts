/**
 * What an agent has to trust to reach this server — decided by the server,
 * and baked into the installer it hands out (Windows, macOS, Linux, .deb).
 *
 * WHY THIS EXISTS. install.sh's recommended transport is "HTTPS, self-signed",
 * and the Docker TLS overlay's default is Caddy's internal CA. Every Windows
 * installer then baked `tlsVerify: true` and nothing else. The agent is Node
 * 22.12, which verifies against the CA list compiled into Node — never the
 * Windows certificate store (`--use-system-ca` arrived in 22.15) — so on the
 * default install every Windows agent failed its first TLS handshake. The
 * installer's own reachability check then told the user to "install the CA on
 * this machine", which Node never reads. Nothing the user could do on the
 * endpoint fixed it.
 *
 * The agent has always supported the two settings that do fix it —
 * `serverCaPath` (verify against this CA) and `serverFingerprint` (pin this
 * leaf) — but nothing filled them in. This module decides which applies, from
 * ground truth, so the installer can carry it:
 *
 *   plain      http:// — nothing to verify.
 *   public     the certificate chains to a CA every agent already trusts.
 *              Nothing is baked; full verification as before.
 *   anchor     the chain ends in a self-signed root (install.sh's certificate
 *              is its own root; a private CA's root may be sent too), or the
 *              operator named the CA in AGENT_SERVER_CA_FILE. The root is
 *              baked and the agent verifies against it — chain AND hostname.
 *   pin        the certificate is self-signed but does not name the address
 *              agents dial (a DNS alias the minting host did not know about).
 *              Verifying against it would fail on the name, so its sha256 is
 *              pinned instead: identity without the name check.
 *   unknown    none of the above can be established — the probe failed, or the
 *              chain stops at an intermediate whose root this server cannot
 *              see. Nothing is baked, and `summary` says what to set.
 *
 * A leaf issued BY a CA is never pinned: it is re-issued on renewal (Caddy's
 * internal leaves live twelve hours), and a pin that works today and cuts off
 * the fleet at the next renewal is worse than an honest failure now.
 *
 * Ground truth means a handshake with ourselves at the address the installer
 * bakes — the same address, SNI and verification the agent will use — not a
 * reading of a certificate file that nginx or Caddy may or may not be serving.
 */
import { TRUST_CARRYING_INSTALLER_VARIANTS } from "@shared/agentInstallers";
import tls from "node:tls";
import { X509Certificate, createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import { networkInterfaces } from "node:os";
import { lookup as dnsLookup } from "node:dns/promises";
import { toBaseUrl } from "./installerBaseUrl";

export type ServerTrustMode = "plain" | "public" | "anchor" | "pin" | "unknown";

export interface ServerTrust {
  mode: ServerTrustMode;
  /** PEM of the certificate(s) the agent verifies against. `anchor` only. */
  caPem?: string;
  /** sha256 of the server's leaf certificate, lowercase hex, no colons. `pin` only. */
  fingerprint?: string;
  /** sha256 of that leaf's public key (SubjectPublicKeyInfo DER), base64 — the
   *  form `curl --pinnedpubkey sha256//…` takes, so a shell installer can pin
   *  its own downloads to the same server the agent pins. `pin` only. */
  spki?: string;
  /** Where the decision came from. `policy`: the address is not one this
   *  server may connect to (thisServerProbeScope), so nothing was probed. */
  source: "AGENT_SERVER_CA_FILE" | "probe" | "scheme" | "policy";
  /** One sentence for the operator: what the installer trusts, or what to set. */
  summary: string;
  /** The anchor's (or pinned leaf's) subject and expiry, for the Agents page. */
  subject?: string;
  notAfter?: string;
}

/** The environment variable naming a CA file to bake instead of probing. */
export const SERVER_CA_FILE_ENV = "AGENT_SERVER_CA_FILE";

const PEM_RE = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

/** Every certificate in a PEM text, normalised. Anything else in the file is ignored. */
export function pemCertificates(text: string): string[] {
  return (String(text || "").match(PEM_RE) || []).map((p) => p.replace(/\r\n/g, "\n").trim() + "\n");
}

function derToPem(der: Buffer): string {
  const b64 = der.toString("base64").replace(/(.{64})/g, "$1\n").replace(/\n$/, "");
  return `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
}

/** sha256 of the DER, lowercase hex — the form the agent's serverFingerprint compares. */
export function certFingerprint(der: Buffer): string {
  return createHash("sha256").update(der).digest("hex");
}

/** sha256 of a certificate's SubjectPublicKeyInfo, base64 — curl's --pinnedpubkey form. */
export function spkiSha256(cert: X509Certificate): string {
  return createHash("sha256").update(cert.publicKey.export({ type: "spki", format: "der" })).digest("base64");
}

/** Self-issued AND self-signed: a root, or install.sh's certificate, which is its own root. */
export function isSelfSigned(cert: X509Certificate): boolean {
  if (cert.subject !== cert.issuer) return false;
  try { return cert.verify(cert.publicKey); } catch { return false; }
}

/**
 * The CA a file names. Every certificate in it is baked — the operator chose
 * the file, and a bundle (root plus intermediates) is what such files usually
 * hold. A file with no parsable certificate is reported, never silently
 * treated as "no CA".
 */
export function trustFromCaFile(file: string): ServerTrust {
  let text: string;
  try { text = readFileSync(file, "utf8"); } catch (e: any) {
    return {
      mode: "unknown", source: "AGENT_SERVER_CA_FILE",
      summary: `${SERVER_CA_FILE_ENV}=${file} could not be read (${e?.code || e?.message || e}); installers carry no CA until it can.`,
    };
  }
  const pems = pemCertificates(text).filter((p) => { try { new X509Certificate(p); return true; } catch { return false; } });
  if (pems.length === 0) {
    return {
      mode: "unknown", source: "AGENT_SERVER_CA_FILE",
      summary: `${SERVER_CA_FILE_ENV}=${file} holds no PEM certificate; installers carry no CA until it does.`,
    };
  }
  const top = new X509Certificate(pems[pems.length - 1]);
  return {
    mode: "anchor", source: "AGENT_SERVER_CA_FILE", caPem: pems.join(""),
    subject: top.subject.replace(/\n/g, ", "), notAfter: new Date(top.validTo).toISOString(),
    summary: `Agent installers trust the CA in ${SERVER_CA_FILE_ENV} (${top.subject.replace(/\n/g, ", ")}).`,
  };
}

/** What one handshake with the server showed. */
export interface PresentedChain {
  /** Leaf first, then each issuer the server sent (and the store found). DER. */
  chain: Buffer[];
  /** Verified against Node's bundled roots alone, hostname included. */
  publicOk: boolean;
  publicError?: string;
  /** Verified against the chain's own self-signed root, hostname included. */
  anchorOk?: boolean;
  anchorError?: string;
  /** The root came from PUBLISHED_CA_PATH, not the handshake; it is last in `chain`. */
  published?: boolean;
}

/**
 * The decision, as a pure function of what the handshakes showed — so the gate
 * can hold every branch without a network.
 */
export function classifyPresentedChain(host: string, p: PresentedChain): ServerTrust {
  if (p.publicOk) {
    return {
      mode: "public", source: "probe",
      summary: `The server's certificate is issued by a public CA that every agent already trusts — nothing extra is baked.`,
    };
  }
  const certs = p.chain.map((der) => new X509Certificate(der));
  if (certs.length === 0) {
    return { mode: "unknown", source: "probe", summary: `The server at ${host} presented no certificate.` };
  }
  const leaf = certs[0];
  const rootIdx = certs.findIndex(isSelfSigned);
  if (rootIdx >= 0) {
    const root = certs[rootIdx];
    const subject = root.subject.replace(/\n/g, ", ");
    if (p.anchorOk) {
      return {
        mode: "anchor", source: "probe", caPem: derToPem(p.chain[rootIdx]),
        subject, notAfter: new Date(root.validTo).toISOString(),
        summary: p.published
          ? `The server's certificate is issued by a private CA (${subject}) that its proxy publishes at ${PUBLISHED_CA_PATH}; ` +
            `it verifies the server's chain, so agent installers carry it and agents verify the server against it.`
          : rootIdx === 0
          ? `The server uses a self-signed certificate (${subject}); agent installers carry it, so agents verify the server against it.`
          : `The server's certificate is issued by a private CA (${subject}); agent installers carry that CA, so agents verify the server against it.`,
      };
    }
    // The root verifies the chain but not the address — or the chain is
    // expired. A SELF-SIGNED leaf is stable for its whole life, so pinning it
    // is safe; a CA-issued one is re-issued on renewal and is not.
    if (rootIdx === 0) {
      return {
        mode: "pin", source: "probe", fingerprint: certFingerprint(p.chain[0]), spki: spkiSha256(leaf),
        subject, notAfter: new Date(leaf.validTo).toISOString(),
        summary: `The server's self-signed certificate (${subject}) does not verify for ${host} (${p.anchorError || "verification failed"}), ` +
          `so agent installers pin its sha256 fingerprint instead.`,
      };
    }
    return {
      mode: "unknown", source: "probe",
      summary: p.published
        ? `${PUBLISHED_CA_PATH} offers ${subject}, but the server's certificate does not verify against it for ${host} ` +
          `(${p.anchorError || "verification failed"}) — so it is not carried. If the certificate does not name ${host}, set PUBLIC_BASE_URL ` +
          `to a name it carries; otherwise set ${SERVER_CA_FILE_ENV} to the right root.`
        : `The server's certificate chains to ${subject} but does not verify for ${host} (${p.anchorError || "verification failed"}). ` +
          `Reissue it to name ${host}, or set PUBLIC_BASE_URL to a name it carries.`,
    };
  }
  // No root in sight. Either the server sends only its leaf (a missing
  // intermediate — the commonest TLS misconfiguration there is, and one that
  // browsers paper over by fetching it themselves) or a chain that stops at an
  // intermediate whose root lives elsewhere (Caddy's internal CA).
  const top = certs[certs.length - 1];
  const issuer = top.issuer.replace(/\n/g, ", ");
  if (certs.length === 1) {
    return {
      mode: "unknown", source: "probe",
      summary: `The server sends only its own certificate, not the CA that issued it (${issuer}) (${p.publicError || "unverified"}). ` +
        `Serve the full chain (fullchain.pem), or set ${SERVER_CA_FILE_ENV} to that CA's PEM file and download the installer again.`,
    };
  }
  return {
    mode: "unknown", source: "probe",
    summary: `The server's certificate chain stops at an intermediate issued by ${issuer}, whose root this server cannot see (${p.publicError || "unverified"}). ` +
      `Set ${SERVER_CA_FILE_ENV} to that root CA's PEM file and download the installer again.`,
  };
}

function hostOf(u: URL): string { return u.hostname.replace(/^\[|\]$/g, ""); }

/** One handshake; resolves with the result, never rejects. */
function handshake(u: URL, ca: string[] | readonly string[], timeoutMs: number, connectHost?: string):
  Promise<{ ok: boolean; error?: string; chain: Buffer[] } | { failed: string }> {
  return new Promise((resolve) => {
    const host = hostOf(u);
    let done = false;
    const finish = (v: any) => { if (!done) { done = true; resolve(v); } };
    let socket: tls.TLSSocket;
    try {
      socket = tls.connect({
        // The address thisServerProbeScope checked, when it checked one: the
        // name is not looked up a second time, so it cannot answer differently
        // now. SNI and the identity check still use the name.
        host: connectHost || host, port: Number(u.port) || 443,
        // SNI only for a name; a literal IP is not a valid server_name.
        ...(isIP(host) ? {} : { servername: host }),
        ca: [...ca],
        rejectUnauthorized: false,
      });
    } catch (e: any) { finish({ failed: String(e?.code || e?.message || e) }); return; }
    socket.setTimeout(timeoutMs, () => { socket.destroy(); finish({ failed: `no TLS handshake within ${timeoutMs / 1000}s` }); });
    socket.once("error", (e: any) => finish({ failed: String(e?.code || e?.message || e) }));
    socket.once("secureConnect", () => {
      const chain: Buffer[] = [];
      let c: any = socket.getPeerCertificate(true);
      const seen = new Set<string>();
      while (c && c.raw && chain.length < 10) {
        const fp = String(c.fingerprint256 || "");
        if (seen.has(fp)) break;
        seen.add(fp);
        chain.push(Buffer.from(c.raw));
        if (!c.issuerCertificate || c.issuerCertificate === c) break;
        c = c.issuerCertificate;
      }
      const err = socket.authorizationError ? String((socket.authorizationError as any).code || socket.authorizationError) : undefined;
      finish({ ok: socket.authorized === true, error: err, chain });
      socket.end();
    });
  });
}

/**
 * Where a reverse proxy in front of ExSIEM may publish the root of a private
 * CA it never sends in the handshake. deploy/Caddyfile serves Caddy's internal
 * root here: its leaves live twelve hours and its intermediates a week, so the
 * root is the only certificate an agent can be given to keep — and Caddy keeps
 * it in a directory only Caddy can read.
 */
export const PUBLISHED_CA_PATH = "/.well-known/exsiem/server-ca.pem";

/**
 * GET the published CA over a connection that does not verify — it is the
 * thing that would let us verify. What comes back is never trusted on its
 * word: the caller bakes it only after a second handshake proves the server's
 * own chain verifies against it for this host.
 */
function fetchPublishedCa(u: URL, timeoutMs: number, connectHost?: string): Promise<string | null> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v: string | null) => { if (!done) { done = true; resolve(v); } };
    const host = hostOf(u);
    let socket: tls.TLSSocket;
    try {
      socket = tls.connect({ host: connectHost || host, port: Number(u.port) || 443, ...(isIP(host) ? {} : { servername: host }), rejectUnauthorized: false });
    } catch { finish(null); return; }
    socket.setTimeout(timeoutMs, () => { socket.destroy(); finish(null); });
    socket.once("error", () => finish(null));
    let raw = "";
    socket.once("secureConnect", () => {
      socket.write(`GET ${PUBLISHED_CA_PATH} HTTP/1.1\r\nHost: ${u.host}\r\nConnection: close\r\nUser-Agent: exsiem-trust-probe\r\n\r\n`);
    });
    socket.setEncoding("latin1");
    socket.on("data", (c: string) => { raw += c; if (raw.length > 65536) { socket.destroy(); finish(null); } });
    socket.once("end", () => {
      const status = /^HTTP\/1\.[01] (\d{3})/.exec(raw);
      finish(status && status[1] === "200" && pemCertificates(raw).length ? raw : null);
    });
  });
}

/** The two handshakes classifyPresentedChain needs. Exposed for the gate. */
export async function probeServerChain(baseUrl: string, timeoutMs = 5000, connectHost?: string): Promise<PresentedChain | { failed: string }> {
  const u = new URL(baseUrl);
  // Node's own bundled roots, explicitly: passing `ca` excludes
  // NODE_EXTRA_CA_CERTS and any system store, so "public" means exactly "a
  // stock agent verifies this".
  const first = await handshake(u, tls.rootCertificates, timeoutMs, connectHost);
  if ("failed" in first) return first;
  const out: PresentedChain = { chain: first.chain, publicOk: first.ok, publicError: first.error };
  if (first.ok) return out;
  let root = first.chain.map((d) => new X509Certificate(d)).find(isSelfSigned);
  if (!root) {
    // No root in the handshake: ask whether the proxy publishes one.
    const published = await fetchPublishedCa(u, timeoutMs, connectHost);
    const candidate = published ? pemCertificates(published).map((p) => new X509Certificate(p)).find(isSelfSigned) : undefined;
    if (candidate) {
      out.chain = [...first.chain, Buffer.from(candidate.raw)];
      out.published = true;
      root = candidate;
    }
  }
  if (root) {
    const second = await handshake(u, [root.toString()], timeoutMs, connectHost);
    if ("failed" in second) { out.anchorOk = false; out.anchorError = second.failed; }
    else { out.anchorOk = second.ok; out.anchorError = second.error; }
  }
  return out;
}

const cache = new Map<string, { at: number; value: ServerTrust }>();
const CACHE_MS = 5 * 60_000;

/** Forget cached decisions (the gate, and a certificate replaced through the UI). */
export function _resetServerTrustCache(): void { cache.clear(); }

/**
 * The addresses this host holds. Loopback is recognised by range instead (see
 * isThisHost), so a name that /etc/hosts maps to 127.0.1.1 — Debian and Ubuntu
 * write that for the machine's own hostname — is still this host.
 */
function hostAddresses(): string[] {
  const out: string[] = [];
  for (const list of Object.values(networkInterfaces())) for (const a of list || []) out.push(a.address);
  return out;
}

const bareAddress = (a: string): string => a.toLowerCase().replace(/%.*$/, "").replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/, "");
const isLoopbackAddress = (a: string): boolean => a === "::1" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(a);

/** Give up on a resolver rather than hold a download behind it. */
function settleWithin<T>(p: Promise<T>, ms: number): Promise<T | null> {
  return Promise.race([p.catch(() => null), new Promise<null>((r) => { setTimeout(() => r(null), ms).unref?.(); })]);
}

export interface ThisServerOpts {
  env?: NodeJS.ProcessEnv;
  timeoutMs?: number;
  /** The addresses this host holds. The gate injects it; default os.networkInterfaces(). */
  ownAddresses?: () => Iterable<string>;
  /** How THIS host resolves a name (getaddrinfo, /etc/hosts included). The gate injects it. */
  lookup?: (host: string) => Promise<string[]>;
}

/** Whether the server may connect to an address, and which address to dial. */
export type ProbeScope = { probe: true; connectHost?: string } | { probe: false; reason: string };

/**
 * May this server open a connection to `u` to read what it presents?
 *
 * WHAT WENT WRONG (EXSIEM-109-012). The address an installer bakes is chosen
 * per request: a `baseUrl` typed on the Agents page, or — with no
 * PUBLIC_BASE_URL — the Host / X-Forwarded-Host the request arrived with, which
 * install.sh's nginx passes through. Every one of those was handed straight to
 * the probe below. So a content developer could make the server open a TLS
 * connection to any host and port — 127.0.0.1:5432, a neighbour on the LAN, a
 * metadata address — and any signed-in user, a viewer included, could do the
 * same through GET /api/agents/installer-capabilities and a forged
 * X-Forwarded-Host. X-ExSIEM-Installer-Trust then reported the target's
 * certificate subject or its connection error: a port scanner, not a blind one.
 *
 * THE RULE. The probe exists to read THIS server's certificate ("a handshake
 * with ourselves"), so it connects only to an address that is this server:
 *
 *   - PUBLIC_BASE_URL, exactly — the operator configured it, and it may be a
 *     load balancer or a NAT address this host cannot see as its own; or
 *   - an address this host holds (its interfaces, or loopback), or a name that
 *     resolves HERE only to such addresses — on a port this server serves:
 *     443, PORT (default 5000), or PUBLIC_BASE_URL's port.
 *
 * The name is resolved once and the connection goes to the address that was
 * checked, so a resolver cannot answer differently between the check and the
 * connection. Anything else gets no connection at all: the decision is
 * `unknown` with source `policy`, and the summary names the one setting that
 * makes such an address probe-able — PUBLIC_BASE_URL, which only someone who
 * can edit the server's configuration can set — or AGENT_SERVER_CA_FILE, which
 * needs no probe.
 */
export async function thisServerProbeScope(u: URL, opts: ThisServerOpts = {}): Promise<ProbeScope> {
  // Spelled out for process.env so the env-reference ratchet sees the reads.
  const configured = toBaseUrl(opts.env ? opts.env.PUBLIC_BASE_URL : process.env.PUBLIC_BASE_URL);
  if (configured && configured === u.origin) return { probe: true };

  const appPort = Number(String((opts.env ? opts.env.PORT : process.env.PORT) || "").trim()) || 5000;
  const served = new Set<number>([443, appPort]);
  if (configured) { const c = new URL(configured); served.add(Number(c.port) || (c.protocol === "https:" ? 443 : 80)); }
  const port = Number(u.port) || 443;
  if (!served.has(port)) return { probe: false, reason: `port ${port} is not one this server serves (${[...served].join(", ")})` };

  const host = hostOf(u);
  let addresses = [host];
  if (!isIP(host)) {
    const look = opts.lookup ?? (async (h: string) => (await dnsLookup(h, { all: true, verbatim: true })).map((r) => r.address));
    addresses = (await settleWithin(look(host), opts.timeoutMs ?? 5000)) ?? [];
    if (addresses.length === 0) return { probe: false, reason: `${host} does not resolve on this server` };
  }
  const own = new Set([...(opts.ownAddresses ?? hostAddresses)()].map(bareAddress));
  const checked = addresses.map(bareAddress);
  const foreign = checked.find((a) => !isLoopbackAddress(a) && !own.has(a));
  if (foreign) {
    return { probe: false, reason: `${foreign === host ? host : `${host} resolves to ${foreign}, which`} is not an address this server holds` };
  }
  // IPv4 first, like the installers themselves (see ownRoutableAddresses).
  return { probe: true, connectHost: bareAddress(checked.find((a) => isIP(a) === 4) ?? checked[0]) };
}

function notThisServer(u: URL, reason: string): ServerTrust {
  return {
    mode: "unknown", source: "policy",
    summary: `This server did not connect to ${u.host} to read its certificate: ${reason}, and it is not PUBLIC_BASE_URL. ` +
      `If agents reach this server at ${u.origin} (NAT, a load balancer, a container port mapping), set PUBLIC_BASE_URL to it, ` +
      `or ${SERVER_CA_FILE_ENV} to the CA it presents, and download again.`,
  };
}

/**
 * What installers for `baseUrl` should carry. Never throws: an installer
 * without a baked anchor is still an installer, and the summary says why.
 *
 * This connects to whatever it is given, so it is for an address the OPERATOR
 * configured (PUBLIC_BASE_URL — see bootstrapInstallerTrust). An address a
 * request chose goes through resolveRequestedServerTrust.
 */
export async function resolveServerTrust(baseUrl: string, opts: { env?: NodeJS.ProcessEnv; timeoutMs?: number } = {}): Promise<ServerTrust> {
  return resolveTrust(baseUrl, opts);
}

/**
 * What installers for `baseUrl` should carry, when `baseUrl` came from a
 * request (an override, the Host header, this host's own addresses): the same
 * decision, but the server connects only if thisServerProbeScope says the
 * address is this server.
 */
export async function resolveRequestedServerTrust(baseUrl: string, opts: ThisServerOpts = {}): Promise<ServerTrust> {
  return resolveTrust(baseUrl, opts, (u) => thisServerProbeScope(u, opts));
}

async function resolveTrust(
  baseUrl: string, opts: { env?: NodeJS.ProcessEnv; timeoutMs?: number }, scopeOf?: (u: URL) => Promise<ProbeScope>,
): Promise<ServerTrust> {
  const env = opts.env ?? process.env;
  let u: URL;
  try { u = new URL(baseUrl); } catch {
    return { mode: "unknown", source: "scheme", summary: `${baseUrl} is not a URL.` };
  }
  if (u.protocol !== "https:") {
    return { mode: "plain", source: "scheme", summary: `Agents reach the server over plain http — there is no certificate to verify.` };
  }
  // Spelled out for process.env so the env-reference ratchet sees the read.
  const file = String((opts.env ? env[SERVER_CA_FILE_ENV] : process.env.AGENT_SERVER_CA_FILE) || "").trim();
  let fileProblem = "";
  if (file) {
    const fromFile = trustFromCaFile(file);
    if (fromFile.mode === "anchor") return fromFile;
    // Set but unusable: say so — and still find out what the server presents,
    // because a public certificate needs no file at all.
    fileProblem = fromFile.summary;
  }
  // Decided BEFORE the cache is consulted: a cached answer for an address the
  // caller may not probe would report it just the same.
  const scope: ProbeScope = scopeOf ? await scopeOf(u) : { probe: true };
  const probed = scope.probe ? await probeTrust(u, opts.timeoutMs ?? 5000, scope.connectHost) : notThisServer(u, scope.reason);
  if (!fileProblem || probed.mode === "public") return probed;
  return { ...probed, summary: `${probed.summary} Note: ${fileProblem}` };
}

async function probeTrust(u: URL, timeoutMs: number, connectHost?: string): Promise<ServerTrust> {
  const key = `${u.hostname}:${u.port || 443}@${connectHost ?? ""}`;
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < CACHE_MS) return hit.value;

  const probed = await probeServerChain(u.toString(), timeoutMs, connectHost);
  const value: ServerTrust = "failed" in probed
    ? {
        mode: "unknown", source: "probe",
        summary: `This server could not open a TLS connection to its own address ${u.host} (${probed.failed}), so installers carry no certificate. ` +
          `If agents fail TLS, set ${SERVER_CA_FILE_ENV} to the CA (or self-signed certificate) the server presents.`,
      }
    : classifyPresentedChain(hostOf(u), probed);
  cache.set(key, { at: Date.now(), value });
  return value;
}

/** The base64 DER of each certificate in `pem`, comma-separated — the form an
 *  MSI property and a PowerShell literal can carry without quoting rules. */
export function caPemToBase64List(pem: string): string {
  return pemCertificates(pem).map((p) => new X509Certificate(p).raw.toString("base64")).join(",");
}

/** The response header the Agents page reads. ASCII, one line. */
export function trustHeader(t: ServerTrust): string {
  return `${t.mode}; ${t.summary}`.replace(/[^\x20-\x7e]/g, "?").slice(0, 600);
}

/**
 * The headers an installer download's page reads. Without this list they are
 * invisible to fetch() behind proxies that strip non-listed headers, and the
 * page could not name the file, explain a fallback or show the trust decision.
 */
export const INSTALLER_EXPOSED_HEADERS =
  "Content-Disposition, X-ExSIEM-Installer-Fallback, X-ExSIEM-Installer-Base-Url, X-ExSIEM-Installer-Base-Url-Source, X-ExSIEM-Installer-Trust";

/**
 * The trust the UNAUTHENTICATED one-line installer (GET /install-agent.sh)
 * carries: the server's certificate, so the one-liner works on the default
 * self-signed install — but only for an address the operator configured in
 * PUBLIC_BASE_URL. A handshake with an address derived from the request would
 * let anyone point the server's probe elsewhere.
 */
export async function bootstrapInstallerTrust(source: string, baseUrl: string): Promise<ServerTrust | undefined> {
  return source === "PUBLIC_BASE_URL" ? resolveServerTrust(baseUrl) : undefined;
}

/**
 * For an installer download: expose the headers above, and for an installer
 * that carries it resolve what the agent must trust to reach `baseUrl` and say
 * so in X-ExSIEM-Installer-Trust. Called BEFORE an agent's key is rotated,
 * like the address, and never throws — an installer that carries nothing is
 * still an installer, and the header says why.
 */
export async function installerTrustFor(
  res: { setHeader(name: string, value: string): unknown }, os: string, baseUrl: string,
): Promise<ServerTrust | undefined> {
  res.setHeader("Access-Control-Expose-Headers", INSTALLER_EXPOSED_HEADERS);
  // Windows got this first; the Mac and Linux installers then stopped at their
  // first `curl` of an agent file, before an agent existed to fail.
  if (!(TRUST_CARRYING_INSTALLER_VARIANTS as string[]).includes(os)) return undefined;
  // The address came from the request — an override or the Host header.
  const trust = await resolveRequestedServerTrust(baseUrl);
  res.setHeader("X-ExSIEM-Installer-Trust", trustHeader(trust));
  return trust;
}
