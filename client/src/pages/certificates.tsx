/**
 * System → Certificates. Everything this deployment needs a certificate for,
 * on one screen: the internal CA that makes it work out of the box, the HTTPS
 * certificate, and the certificate Windows agent installers are signed with.
 * Server side: server/certificates.ts, server/routes/certificates.ts.
 */
import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BadgeCheck, Download, FileKey2, Globe, KeyRound, Landmark, Lock, RefreshCw, ShieldAlert, Trash2, Upload } from "lucide-react";
import { RoleGuard } from "@/components/RoleGuard";
import SIEMNavigation from "@/components/SIEMNavigation";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { formatDate } from "@/lib/clock";

interface Summary {
  subject: string;
  issuer: string;
  notAfter: string;
  daysLeft: number;
  sha256: string;
  names?: string[];
}
interface Status {
  tools: { openssl: boolean; osslsigncode: boolean };
  internalCa: ({ present: true; createdAt: string } & Summary) | { present: false };
  pendingCsr: { csrPem: string; names: string[]; createdAt: string } | null;
  codeSigning: ({ configured: true; source: "internal-ca" | "uploaded" } & Summary & SigningState) | ({ configured: false } & SigningState);
  suggestedHostnames: string[];
  https: { configured: boolean; path: string; info?: { subject: string; issuer: string; validTo: string; daysLeft: number; sans: string[]; selfSigned: boolean }; error?: string };
  acme: { configured: false } | {
    configured: true; directoryUrl: string; staging: boolean; email: string; names: string[];
    issuedAt: string | null; lastAttemptAt: string | null; lastError: string | null; renewing: boolean; renewsAt: string | null;
    installsAutomatically: boolean;
  };
}
interface SigningState { active: boolean; reason?: string; timestampUrl: string | null }
interface InstallResult {
  needsConfirmation?: boolean;
  warning?: string;
  written?: boolean;
  reloaded?: boolean;
  certPath?: string;
  errors?: string[];
  warnings?: string[];
  manualCommand?: string;
}

const KEY = ["/api/certificates"];

function Expiry({ notAfter, daysLeft }: { notAfter: string; daysLeft: number }) {
  return (
    <span>
      {formatDate(notAfter)}{" "}
      <span className={daysLeft < 0 ? "text-red-600" : daysLeft <= 30 ? "text-amber-600" : "text-muted-foreground"}>
        ({daysLeft < 0 ? "expired" : `${daysLeft} days left`})
      </span>
    </span>
  );
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return <div className="text-sm"><span className="text-muted-foreground">{label}:</span> <span className="break-all">{children}</span></div>;
}

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/x-pem-file" }));
  const a = document.createElement("a");
  a.href = url; a.download = name; a.click();
  URL.revokeObjectURL(url);
}

const names = (text: string) => text.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);

export default function CertificatesPage({ embedded = false }: { embedded?: boolean } = {}) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const { data, isLoading, error } = useQuery<Status>({ queryKey: KEY });
  const refresh = () => qc.invalidateQueries({ queryKey: KEY });
  const fail = (e: any) => toast({ title: "Not done", description: String(e?.message ?? e).replace(/^\d{3}: /, ""), variant: "destructive" });

  // ── Internal CA ──
  const [org, setOrg] = useState("");
  const createCa = useMutation({
    mutationFn: (replace: boolean) => apiJson("/api/certificates/internal-ca", "POST", { organisation: org, replace }),
    onSuccess: () => { toast({ title: "Internal CA created" }); void refresh(); },
    onError: fail,
  });

  // ── HTTPS ──
  const [hosts, setHosts] = useState("");
  useEffect(() => {
    if (!data || hosts) return;
    const current = data.https.info?.sans ?? [];
    setHosts(Array.from(new Set([...current.map((s) => s.replace(/^IP Address:/i, "")), ...data.suggestedHostnames])).join("\n"));
  }, [data, hosts]);
  const [certText, setCertText] = useState("");
  const [keyText, setKeyText] = useState("");
  const [result, setResult] = useState<InstallResult | null>(null);
  const [pending, setPending] = useState<null | { url: string; body: Record<string, unknown> }>(null);

  const install = useMutation({
    mutationFn: (req: { url: string; body: Record<string, unknown> }) => apiJson<InstallResult>(req.url, "POST", req.body).then((r) => ({ r, req })),
    onSuccess: ({ r, req }) => {
      if (r.needsConfirmation) { setPending(req); setResult(r); return; }
      setPending(null); setResult(r);
      if (r.written && r.reloaded) toast({ title: "HTTPS certificate installed", description: "nginx reloaded — it is live." });
      else if (r.manualCommand) toast({ title: "One step left", description: "Run the command shown, once, as root." });
      void refresh();
    },
    onError: fail,
  });
  const [acmeEmail, setAcmeEmail] = useState("");
  const [acmeDirectory, setAcmeDirectory] = useState<"letsencrypt" | "letsencrypt-staging" | "custom">("letsencrypt");
  const [acmeUrl, setAcmeUrl] = useState("");
  const [acmeAgree, setAcmeAgree] = useState(false);
  useEffect(() => {
    if (data?.acme.configured && !acmeEmail) setAcmeEmail(data.acme.email);
  }, [data, acmeEmail]);
  const stopAcme = useMutation({
    mutationFn: () => apiJson("/api/certificates/https/acme", "DELETE"),
    onSuccess: () => { toast({ title: "Automatic renewal stopped", description: "The certificate stays until it expires or is replaced." }); void refresh(); },
    onError: fail,
  });
  const csr = useMutation({
    mutationFn: () => apiJson("/api/certificates/https/csr", "POST", { hostnames: names(hosts), organisation: org || undefined }),
    onSuccess: () => { toast({ title: "Signing request created" }); void refresh(); },
    onError: fail,
  });
  const discardCsr = useMutation({
    mutationFn: () => apiJson("/api/certificates/https/csr", "DELETE"),
    onSuccess: () => void refresh(),
    onError: fail,
  });

  // ── Code signing ──
  const [pfx, setPfx] = useState<File | null>(null);
  const [pfxPassword, setPfxPassword] = useState("");
  const issueSigning = useMutation({
    mutationFn: () => apiJson("/api/certificates/code-signing/issue", "POST", { organisation: org || undefined }),
    onSuccess: () => { toast({ title: "Installers will be signed", description: "With a certificate from the internal CA." }); void refresh(); },
    onError: fail,
  });
  const uploadSigning = useMutation({
    mutationFn: async () => {
      if (!pfx) throw new Error("Choose a .pfx or .p12 file");
      const bytes = new Uint8Array(await pfx.arrayBuffer());
      let bin = "";
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return apiJson("/api/certificates/code-signing/upload", "POST", { pfxBase64: btoa(bin), password: pfxPassword });
    },
    onSuccess: () => { setPfx(null); setPfxPassword(""); toast({ title: "Installers will be signed", description: "With your certificate." }); void refresh(); },
    onError: fail,
  });
  const removeSigning = useMutation({
    mutationFn: () => apiJson("/api/certificates/code-signing", "DELETE"),
    onSuccess: () => { toast({ title: "Installer signing turned off" }); void refresh(); },
    onError: fail,
  });

  const ca = data?.internalCa;
  const cs = data?.codeSigning;

  return (
    <RoleGuard minimum="superadmin">
      <div>
        {!embedded && <SIEMNavigation title="Certificates" icon={Lock} />}
        <div className="container mx-auto px-4 py-8 space-y-6 max-w-5xl">
          <div>
            <h1 className="text-3xl font-bold text-foreground flex items-center gap-3"><Lock className="h-8 w-8 text-purple-600" /> Certificates</h1>
            <p className="text-gray-600 dark:text-gray-300 mt-1">
              The HTTPS certificate and the certificate Windows agent installers are signed with — your own, or issued
              here by an internal CA so it works before you buy anything.
            </p>
          </div>

          {isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
          {error && <p className="text-sm text-red-600">{String((error as any)?.message ?? error)}</p>}
          {data && !data.tools.openssl && (
            <p className="text-sm text-red-600">openssl is not installed on the ExSIEM server, so nothing can be issued here (apt install openssl).</p>
          )}

          {/* ── Internal CA ── */}
          <Card>
            <CardHeader>
              <CardTitle className="text-lg flex items-center gap-2"><Landmark className="h-5 w-5" /> Internal certificate authority</CardTitle>
              <CardDescription>
                Issues this server's HTTPS certificate and its code-signing certificate. Deploy its certificate to your
                endpoints once and both are trusted there.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {ca?.present ? (
                <>
                  <Fact label="Subject">{ca.subject}</Fact>
                  <Fact label="Expires"><Expiry notAfter={ca.notAfter} daysLeft={ca.daysLeft} /></Fact>
                  <Fact label="SHA-256">{ca.sha256}</Fact>
                  <div className="flex flex-wrap gap-2">
                    <Button asChild variant="outline" data-testid="button-download-ca">
                      <a href="/api/certificates/internal-ca.crt"><Download className="h-4 w-4 mr-2" /> Download CA certificate</a>
                    </Button>
                    <Button variant="ghost" className="text-red-600" disabled={createCa.isPending}
                      onClick={() => { if (window.confirm("Replace the internal CA? Endpoints that trust the current CA will not trust anything the new one issues, and agents anchored on it will refuse the server until reinstalled.")) createCa.mutate(true); }}>
                      Replace CA…
                    </Button>
                  </div>
                  <div className="rounded-md bg-muted p-3 text-xs space-y-1">
                    <div className="font-medium text-sm">Trust it on Windows endpoints</div>
                    <div>Group Policy: Computer Configuration → Windows Settings → Security Settings → Public Key Policies → Trusted Root Certification Authorities → Import.</div>
                    <div>Intune: Devices → Configuration → Create → Templates → Trusted certificate.</div>
                    <div>One machine, as Administrator:</div>
                    <pre className="whitespace-pre-wrap">Import-Certificate -FilePath .\exsiem-internal-ca.crt -CertStoreLocation Cert:\LocalMachine\Root</pre>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    Its private key is kept on this server, encrypted. Whoever controls the server could sign software
                    your endpoints trust — as they already could through the agent update channel.
                  </p>
                </>
              ) : (
                <div className="flex flex-wrap items-end gap-2">
                  <div className="space-y-1">
                    <Label htmlFor="org">Organisation name (optional)</Label>
                    <Input id="org" value={org} onChange={(e) => setOrg(e.target.value)} placeholder="Acme Corp" className="w-64" />
                  </div>
                  <Button onClick={() => createCa.mutate(false)} disabled={createCa.isPending || !data?.tools.openssl} data-testid="button-create-ca">
                    {createCa.isPending ? "Creating…" : "Create internal CA"}
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>

          {/* ── HTTPS ── */}
          <Card>
            <CardHeader>
              <CardTitle className="text-lg flex items-center gap-2"><KeyRound className="h-5 w-5" /> HTTPS certificate</CardTitle>
              <CardDescription>What browsers and agents see when they connect. Installed into nginx and reloaded — no SSH.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {data?.https.configured && data.https.info ? (
                <div className="space-y-1">
                  <Fact label="Subject">{data.https.info.subject.replace(/\n/g, ", ")}</Fact>
                  <Fact label="Issuer">{data.https.info.selfSigned ? "self-signed" : data.https.info.issuer.replace(/\n/g, ", ")}</Fact>
                  <Fact label="Expires"><Expiry notAfter={data.https.info.validTo} daysLeft={data.https.info.daysLeft} /></Fact>
                  {data.https.info.sans?.length > 0 && <Fact label="Names">{data.https.info.sans.join(", ")}</Fact>}
                </div>
              ) : (
                <p className="text-sm text-muted-foreground">{data?.https.error ?? "No certificate installed."} <span className="text-xs">({data?.https.path})</span></p>
              )}

              <div className="space-y-1">
                <Label htmlFor="hosts">Names the server is reached by (one per line — hostnames and IP addresses)</Label>
                <Textarea id="hosts" rows={3} value={hosts} onChange={(e) => setHosts(e.target.value)} className="font-mono text-xs" data-testid="textarea-hostnames" />
              </div>

              <Tabs defaultValue="internal">
                <TabsList className="flex-wrap h-auto">
                  <TabsTrigger value="internal">Issue from internal CA</TabsTrigger>
                  <TabsTrigger value="acme">Let's Encrypt</TabsTrigger>
                  <TabsTrigger value="csr">Your CA signs it</TabsTrigger>
                  <TabsTrigger value="paste">Paste certificate and key</TabsTrigger>
                </TabsList>

                <TabsContent value="internal" className="space-y-2 pt-2">
                  <p className="text-sm text-muted-foreground">
                    Issued for the names above, valid 825 days. Agents installed after this trust the internal CA, so a
                    renewal from it changes nothing on the endpoints.
                  </p>
                  <Button disabled={!ca?.present || install.isPending || names(hosts).length === 0}
                    onClick={() => install.mutate({ url: "/api/certificates/https/issue", body: { hostnames: names(hosts) } })}
                    data-testid="button-issue-https">
                    {install.isPending ? "Installing…" : "Issue and install"}
                  </Button>
                  {!ca?.present && <p className="text-xs text-muted-foreground">Create the internal CA first.</p>}
                </TabsContent>

                <TabsContent value="acme" className="space-y-3 pt-2">
                  <p className="text-sm text-muted-foreground">
                    A certificate every browser and agent already trusts, free, renewed automatically about 30 days before
                    it expires. Let's Encrypt checks that each name above points at this server by fetching
                    <span className="font-mono"> http://&lt;name&gt;/.well-known/acme-challenge/…</span> — so the names must be in
                    public DNS and port 80 reachable from the internet. Not for IP addresses, wildcards or internal-only names:
                    use the internal CA for those.
                  </p>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1">
                      <Label htmlFor="acme-email">Email for expiry notices (optional)</Label>
                      <Input id="acme-email" type="email" value={acmeEmail} onChange={(e) => setAcmeEmail(e.target.value)} placeholder="ops@example.com" data-testid="input-acme-email" />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="acme-ca">Certificate authority</Label>
                      <select id="acme-ca" value={acmeDirectory} onChange={(e) => setAcmeDirectory(e.target.value as typeof acmeDirectory)}
                        className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm" data-testid="select-acme-ca">
                        <option value="letsencrypt">Let's Encrypt</option>
                        <option value="letsencrypt-staging">Let's Encrypt staging (untrusted test certificates)</option>
                        <option value="custom">Another ACME CA…</option>
                      </select>
                    </div>
                  </div>
                  {acmeDirectory === "custom" && (
                    <div className="space-y-1">
                      <Label htmlFor="acme-url">ACME directory URL</Label>
                      <Input id="acme-url" value={acmeUrl} onChange={(e) => setAcmeUrl(e.target.value)} placeholder="https://ca.example.com/acme/directory" className="font-mono text-xs" />
                      <p className="text-xs text-muted-foreground">
                        One that needs no external account binding. If its root is not publicly trusted, agents will not trust it
                        either — for a private CA use "Your CA signs it".
                      </p>
                    </div>
                  )}
                  {acmeDirectory === "letsencrypt-staging" && (
                    <p className="text-xs text-amber-700 dark:text-amber-300">
                      Staging certificates are trusted by nothing — browsers warn and agents refuse them. Use it to check DNS and
                      port 80, then issue from Let's Encrypt.
                    </p>
                  )}
                  <label className="flex items-start gap-2 text-sm">
                    <input type="checkbox" checked={acmeAgree} onChange={(e) => setAcmeAgree(e.target.checked)} className="mt-1" data-testid="checkbox-acme-agree" />
                    <span>
                      I agree to the certificate authority's terms of service
                      {acmeDirectory !== "custom" && <> (<a className="underline" href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer">Let's Encrypt</a>)</>}.
                    </span>
                  </label>
                  <Button disabled={install.isPending || !acmeAgree || names(hosts).length === 0 || (acmeDirectory === "custom" && !acmeUrl.trim()) || !data?.tools.openssl}
                    onClick={() => install.mutate({ url: "/api/certificates/https/acme", body: {
                      hostnames: names(hosts), email: acmeEmail.trim() || undefined, directory: acmeDirectory,
                      directoryUrl: acmeDirectory === "custom" ? acmeUrl.trim() : undefined, agreeTos: true,
                    } })}
                    data-testid="button-acme-issue">
                    {install.isPending ? "Asking the certificate authority…" : "Get certificate and install"}
                  </Button>
                  {data?.acme.configured && (
                    <div className="rounded-md bg-muted p-3 text-xs space-y-1" data-testid="acme-status">
                      <div className="font-medium text-sm flex items-center gap-2"><RefreshCw className="h-4 w-4" />
                        {data.acme.renewing ? "Renewing automatically" : "Not renewing — the certificate being served was not issued here"}
                      </div>
                      <div><Globe className="h-3 w-3 inline mr-1" />{new URL(data.acme.directoryUrl).host}{data.acme.staging ? " (staging)" : ""} — {data.acme.names.join(", ")}</div>
                      {data.acme.issuedAt && <div>Last issued {formatDate(data.acme.issuedAt)}</div>}
                      {data.acme.renewsAt && <div>Next renewal from {formatDate(data.acme.renewsAt)}</div>}
                      {data.acme.renewing && !data.acme.installsAutomatically && (
                        <div className="text-amber-700 dark:text-amber-300">
                          This server cannot install a certificate by itself, so renewals will wait for you. Run once, as root:{" "}
                          <span className="font-mono">sudo bash install.sh --enable-cert-ui</span> (from your ExSIEM clone) — then they install themselves.
                        </div>
                      )}
                      {data.acme.lastError && <div className="text-red-700 dark:text-red-300">Last attempt failed{data.acme.lastAttemptAt ? ` (${formatDate(data.acme.lastAttemptAt)})` : ""}: {data.acme.lastError}</div>}
                      <Button size="sm" variant="ghost" className="text-red-600 px-0 h-auto" disabled={stopAcme.isPending} onClick={() => stopAcme.mutate()}>Stop renewing</Button>
                    </div>
                  )}
                </TabsContent>

                <TabsContent value="csr" className="space-y-2 pt-2">
                  <p className="text-sm text-muted-foreground">
                    The key is generated here and never leaves the server. Give the request to your CA (Active Directory
                    Certificate Services, or any other) and paste back what it issues — no key needed.
                  </p>
                  {data?.pendingCsr ? (
                    <div className="space-y-2">
                      <Fact label="Pending request for">{data.pendingCsr.names.join(", ")}</Fact>
                      <Textarea readOnly rows={5} value={data.pendingCsr.csrPem} className="font-mono text-xs" data-testid="textarea-csr" />
                      <div className="flex flex-wrap gap-2">
                        <Button variant="outline" onClick={() => download("exsiem.csr", data.pendingCsr!.csrPem)}><Download className="h-4 w-4 mr-2" /> Download request</Button>
                        <Button variant="ghost" onClick={() => discardCsr.mutate()}>Discard request</Button>
                      </div>
                      <Label htmlFor="signed">The certificate your CA issued (PEM — include its chain)</Label>
                      <Textarea id="signed" rows={5} value={certText} onChange={(e) => setCertText(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" className="font-mono text-xs" />
                      <Button disabled={!certText.trim() || install.isPending}
                        onClick={() => install.mutate({ url: "/api/certificates/https/install", body: { cert: certText } })}>
                        {install.isPending ? "Installing…" : "Install"}
                      </Button>
                    </div>
                  ) : (
                    <Button onClick={() => csr.mutate()} disabled={csr.isPending || names(hosts).length === 0 || !data?.tools.openssl} data-testid="button-create-csr">
                      {csr.isPending ? "Creating…" : "Create signing request"}
                    </Button>
                  )}
                </TabsContent>

                <TabsContent value="paste" className="space-y-2 pt-2">
                  <Label htmlFor="cert">Certificate (PEM — full chain)</Label>
                  <Textarea id="cert" rows={5} value={certText} onChange={(e) => setCertText(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" className="font-mono text-xs" data-testid="textarea-cert" />
                  <Label htmlFor="key">Private key (PEM)</Label>
                  <Textarea id="key" rows={4} value={keyText} onChange={(e) => setKeyText(e.target.value)} placeholder="-----BEGIN PRIVATE KEY-----" className="font-mono text-xs" data-testid="textarea-key" />
                  <Button disabled={!certText.trim() || !keyText.trim() || install.isPending}
                    onClick={() => install.mutate({ url: "/api/certificates/https/install", body: { cert: certText, key: keyText } })}
                    data-testid="button-install-cert">
                    {install.isPending ? "Installing…" : "Validate and install"}
                  </Button>
                </TabsContent>
              </Tabs>

              {result?.needsConfirmation && pending && (
                <div className="rounded-md border border-amber-300 bg-amber-50 dark:bg-amber-900/20 p-3 text-sm space-y-2">
                  <div className="flex items-center gap-2 font-medium"><ShieldAlert className="h-4 w-4" /> Installed agents will stop connecting</div>
                  <p>{result.warning}</p>
                  <div className="flex gap-2">
                    <Button size="sm" variant="destructive" onClick={() => install.mutate({ ...pending, body: { ...pending.body, confirmRootChange: true } })}>Install anyway</Button>
                    <Button size="sm" variant="outline" onClick={() => { setPending(null); setResult(null); }}>Cancel</Button>
                  </div>
                </div>
              )}
              {result && !result.needsConfirmation && (
                <div className="rounded-md border p-3 text-sm space-y-1">
                  <div>{result.written ? `Written to ${result.certPath}` : "Not written directly"}</div>
                  <div>{result.reloaded ? "nginx reloaded — the certificate is live" : "nginx not reloaded yet"}</div>
                  {result.errors?.map((er, i) => <div key={i} className="text-red-700 dark:text-red-300 text-xs">• {er}</div>)}
                  {result.warnings?.map((w, i) => <div key={i} className="text-amber-700 dark:text-amber-300 text-xs">• {w}</div>)}
                  {result.manualCommand && <pre className="text-xs bg-muted p-2 rounded whitespace-pre-wrap">{result.manualCommand}</pre>}
                </div>
              )}
            </CardContent>
          </Card>

          {/* ── Code signing ── */}
          <Card>
            <CardHeader>
              <CardTitle className="text-lg flex items-center gap-2"><FileKey2 className="h-5 w-5" /> Windows installer signing</CardTitle>
              <CardDescription>
                Signs every Windows installer this server hands out — each agent's MSI and EXE, the generic MSI for Group
                Policy and Intune, and the EXE agents upgrade themselves with.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {cs?.configured ? (
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    {cs.active
                      ? <Badge className="bg-green-600"><BadgeCheck className="h-3 w-3 mr-1" /> Signing</Badge>
                      : <Badge variant="destructive">Not signing</Badge>}
                    <Badge variant="outline">{cs.source === "internal-ca" ? "Internal CA" : "Uploaded"}</Badge>
                  </div>
                  <Fact label="Publisher">{cs.subject}</Fact>
                  <Fact label="Issued by">{cs.issuer}</Fact>
                  <Fact label="Expires"><Expiry notAfter={cs.notAfter} daysLeft={cs.daysLeft} /></Fact>
                  {!cs.active && cs.reason && <p className="text-sm text-red-600">{cs.reason}</p>}
                  <p className="text-xs text-muted-foreground">
                    {cs.timestampUrl
                      ? `Signatures are timestamped by ${cs.timestampUrl}, so they stay valid after the certificate expires.`
                      : "Signatures are not timestamped (EXSIEM_CODE_SIGNING_TIMESTAMP_URL is not set): installers signed now stop validating when this certificate expires."}
                  </p>
                  <Button variant="ghost" className="text-red-600" disabled={removeSigning.isPending}
                    onClick={() => { if (window.confirm("Stop signing installers? Downloads go back to unsigned.")) removeSigning.mutate(); }}>
                    <Trash2 className="h-4 w-4 mr-2" /> Stop signing
                  </Button>
                </div>
              ) : (
                <p className="text-sm text-muted-foreground">{cs?.reason ?? "Installers are served unsigned."}</p>
              )}
              {data && !data.tools.osslsigncode && (
                <p className="text-sm text-amber-700 dark:text-amber-300">osslsigncode is not installed on the ExSIEM server — install it (apt install osslsigncode) before turning signing on.</p>
              )}

              <div className="grid gap-4 md:grid-cols-2 pt-2">
                <div className="space-y-2 rounded-md border p-3">
                  <div className="font-medium text-sm">Use the internal CA</div>
                  <p className="text-xs text-muted-foreground">Free, and trusted wherever the CA certificate above is deployed. SmartScreen reputation is separate and not something a private CA earns.</p>
                  <Button variant="outline" disabled={!ca?.present || issueSigning.isPending} onClick={() => issueSigning.mutate()} data-testid="button-issue-signing">
                    {issueSigning.isPending ? "Issuing…" : cs?.configured ? "Re-issue from internal CA" : "Issue and start signing"}
                  </Button>
                  {!ca?.present && <p className="text-xs text-muted-foreground">Create the internal CA first.</p>}
                </div>
                <div className="space-y-2 rounded-md border p-3">
                  <div className="font-medium text-sm">Use your own certificate</div>
                  <p className="text-xs text-muted-foreground">A code-signing certificate exported as .pfx/.p12 with its private key — from your CA or a commercial one.</p>
                  <Input type="file" accept=".pfx,.p12,application/x-pkcs12" onChange={(e) => setPfx(e.target.files?.[0] ?? null)} data-testid="input-pfx" />
                  <Input type="password" placeholder="PFX password" value={pfxPassword} onChange={(e) => setPfxPassword(e.target.value)} autoComplete="off" />
                  <Button variant="outline" disabled={!pfx || uploadSigning.isPending} onClick={() => uploadSigning.mutate()} data-testid="button-upload-pfx">
                    <Upload className="h-4 w-4 mr-2" /> {uploadSigning.isPending ? "Checking…" : "Upload and start signing"}
                  </Button>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </RoleGuard>
  );
}
