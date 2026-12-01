import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { useToast } from "@/hooks/use-toast";
import { useRole } from "@/hooks/useRole";
import { apiJson, tenantHeaders } from "@/lib/queryClient";
import { formatDateTime } from "@/lib/clock";
import { copyText } from "@/lib/copyText";
import {
  Key, CheckCircle, XCircle, Loader2, ExternalLink, Server, Users, Copy, Plus, Trash2, Pencil,
  ChevronDown, PlugZap, UserPlus, AlertTriangle,
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";
import { RoleGuard } from "@/components/RoleGuard";
import {
  SSO_CONNECTORS, ssoConnector, connectorForConfig, connectorValuesFromConfig, connectorToConfig, parseDomainList,
  type SsoConnector, type SsoConnectorId, type SsoConnectorFieldKey,
} from "@shared/ssoProviders";

/**
 * Sign-in & Access → SSO.
 *
 * An admin connects an identity provider by name — Microsoft Entra ID, Google
 * Workspace, Okta, any other OIDC provider, or SAML — pastes the two or three
 * values the provider's console gives them, and turns it on. The issuer, the
 * scopes and the provider's own safety rules come from shared/ssoProviders.ts;
 * the configuration itself is the per-tenant one server/ssoConfig.ts stores
 * (/api/sso-configs). Below it: SCIM, so the same provider can create and
 * remove accounts, and LDAP for an on-premises directory.
 *
 * Nothing on this page needs the server's .env or a restart. SCIM's switch and
 * the LDAP connection are saved in the database (server/directorySettings.ts);
 * SCIM_ENABLED and LDAP_* still work, and the page says when they are the ones
 * in force.
 */

// The Roles page's "Configure Okta / Duo / Azure AD" buttons land here with
// ?provider=…; each opens the matching connector's setup.
const PROVIDER_HINTS: Record<string, SsoConnectorId> = {
  okta: "okta",
  azure: "microsoft",
  microsoft: "microsoft",
  entra: "microsoft",
  google: "google",
  duo: "oidc", // Duo Single Sign-On speaks OIDC (and SAML)
  oidc: "oidc",
  saml: "saml",
};

const NEW_USER_ROLES = [
  { value: "viewer", label: "Viewer" },
  { value: "analyst", label: "Analyst" },
  { value: "content_developer", label: "Content developer" },
];
const GROUP_ROLES = [...NEW_USER_ROLES, { value: "admin", label: "Admin" }];

/** A stored connector as GET /api/sso-configs describes it (secrets masked as "***"). */
interface StoredConnector {
  id: string;
  protocol: "oidc" | "saml";
  enabled: boolean;
  displayName: string | null;
  callbackUrl: string | null;
  issuerUrl: string | null;
  discoveryUrl: string | null;
  clientId: string | null;
  clientSecret: string | null;
  entryPoint: string | null;
  idpCert: string | null;
  issuer: string | null;
  allowedEmailDomains: string[];
  jitProvisioning: boolean;
  defaultRole: string | null;
  groupToRoleMap: Record<string, string>;
  endpoints?: { startUrl: string; callbackUrl: string; metadataUrl: string | null };
  source?: "database" | "env";
}

interface ConnectorList {
  configs: StoredConnector[];
  envFallback: StoredConnector[];
  publicOrigin?: string;
  message?: string;
  schemaError?: string;
}

interface TestResult {
  success: boolean;
  message: string;
  checks: { name: string; ok: boolean; detail: string }[];
}

/**
 * A request with the tenant transport's headers that hands back the body
 * whatever the status: a refused save explains itself in `errors[]`, which the
 * shared helpers reduce to one line.
 */
async function send(url: string, method: string, body?: unknown): Promise<{ ok: boolean; status: number; json: any }> {
  const res = await fetch(url, {
    method,
    credentials: "include",
    headers: tenantHeaders(body !== undefined ? { "Content-Type": "application/json" } : {}),
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let json: any = null;
  try { json = await res.json(); } catch { /* empty body */ }
  return { ok: res.ok, status: res.status, json };
}

function problemsOf(r: { status: number; json: any }): string[] {
  const errors: string[] = Array.isArray(r.json?.errors) ? r.json.errors.map(String) : [];
  if (errors.length) return errors;
  return [String(r.json?.message ?? r.json?.error ?? `The server answered ${r.status}.`)];
}

function newId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") return crypto.randomUUID();
  // crypto.randomUUID is missing on plain-http origins in some browsers.
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

function originOf(url: string | null | undefined): string {
  try { return url && /^https?:\/\//i.test(url) ? new URL(url).origin : ""; } catch { return ""; }
}

/** Providers redirect only to https, except to the machine itself. */
function originIsAcceptable(origin: string): boolean {
  try {
    const u = new URL(origin);
    return u.protocol === "https:" || ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  } catch { return false; }
}

function CopyValue({ value, testId }: { value: string; testId?: string }) {
  const { toast } = useToast();
  return (
    <span className="inline-flex max-w-full items-center gap-1 align-middle">
      <code className="truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs" data-testid={testId}>{value}</code>
      <Button
        type="button" variant="ghost" size="icon" className="h-6 w-6 shrink-0"
        title="Copy"
        onClick={() => {
          // copyText falls back to execCommand where the async clipboard API is
          // missing (a plain-http origin), and says whether the copy happened.
          void copyText(value).then((copied) => toast(copied
            ? { title: "Copied" }
            : { title: "Could not copy — select the text and copy it", variant: "destructive" }));
        }}
      >
        <Copy className="h-3.5 w-3.5" />
      </Button>
    </span>
  );
}

/** A provider's setup step, with {redirectUri} / {entityId} shown as copyable values. */
function Step({ text, values }: { text: string; values: Record<string, string> }) {
  const parts = text.split(/(\{redirectUri\}|\{entityId\})/);
  return (
    <>
      {parts.map((p, i) => {
        const m = /^\{(redirectUri|entityId)\}$/.exec(p);
        return m ? <CopyValue key={i} value={values[m[1]]} testId={`step-${m[1]}`} /> : <span key={i}>{p}</span>;
      })}
    </>
  );
}

// ── The setup wizard ──────────────────────────────────────────────────────────

interface WizardProps {
  connector: SsoConnector;
  /** The stored row this protocol already has, if any — the wizard then edits it. */
  existing: StoredConnector | null;
  publicOrigin: string;
  onClose: () => void;
  onSaved: () => void;
}

function ConnectorWizard({ connector, existing, publicOrigin, onClose, onSaved }: WizardProps) {
  const { toast } = useToast();
  const sameProvider = !!existing && connectorForConfig(existing) === connector.id;
  const [id] = useState(() => existing?.id ?? newId());
  const origin = originOf(existing?.endpoints?.callbackUrl) || publicOrigin || window.location.origin;
  const redirectUri = `${origin}/api/auth/sso/${id}/callback`;
  const entityId = existing?.issuer || `${origin}/api/auth/sso/${id}/metadata`;

  const [values, setValues] = useState<Partial<Record<SsoConnectorFieldKey, string>>>(
    () => (sameProvider && existing ? connectorValuesFromConfig(existing) : {}),
  );
  const [domains, setDomains] = useState(() => (existing?.allowedEmailDomains ?? []).join(", "));
  const [jit, setJit] = useState(() => existing ? existing.jitProvisioning : true);
  const [defaultRole, setDefaultRole] = useState(() => existing?.defaultRole || "viewer");
  const [groups, setGroups] = useState<{ group: string; role: string }[]>(
    () => Object.entries(existing?.groupToRoleMap ?? {}).map(([group, role]) => ({ group, role })),
  );
  const [problems, setProblems] = useState<string[]>([]);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [test, setTest] = useState<TestResult | null>(null);
  const [busy, setBusy] = useState<"" | "test" | "save">("");

  // Editing the same provider with the secret left blank keeps the stored one.
  const keepSecret = sameProvider && !!existing?.clientSecret && !String(values.clientSecret ?? "").trim();
  const domainList = parseDomainList(domains);

  function payload(enabled: boolean): Record<string, unknown> {
    const { config } = connectorToConfig(connector.id, values, { keepSecret });
    const body: Record<string, unknown> = {
      ...config,
      enabled,
      allowedEmailDomains: domainList,
      jitProvisioning: jit,
      defaultRole,
      groupToRoleMap: connector.groups.supported
        ? Object.fromEntries(groups.filter((g) => g.group.trim()).map((g) => [g.group.trim(), g.role]))
        : {},
    };
    // A stored secret travels as the mask; the server keeps the real one.
    if (keepSecret) body.clientSecret = "***";
    // The redirect URI needs an absolute origin. With PUBLIC_BASE_URL unset,
    // the address the admin is using is the one they registered.
    if (!publicOrigin && !originOf(existing?.callbackUrl)) body.callbackUrl = origin;
    if (connector.protocol === "saml") body.issuer = entityId;
    // A discovery URL pinned for another issuer would send this connector's
    // secret to the old provider. A changed issuer drops it.
    if (connector.protocol === "oidc" && existing && existing.issuerUrl !== config.issuerUrl) body.discoveryUrl = null;
    return body;
  }

  function localProblems(): string[] {
    const { errors } = connectorToConfig(connector.id, values, { keepSecret });
    const out = [...errors];
    if (connector.requiresDomains && domainList.length === 0) out.push(`${connector.name} needs at least one allowed domain — otherwise any ${connector.buttonLabel} account could sign in.`);
    if (jit && domainList.length === 0 && !connector.requiresDomains) out.push("Creating accounts on first sign-in needs at least one allowed email domain.");
    return out;
  }

  async function runTest() {
    const local = localProblems();
    setProblems(local);
    setTest(null);
    if (local.length) return;
    setBusy("test");
    try {
      const r = await send("/api/sso-configs/test", "POST", payload(true));
      if (r.ok) setTest(r.json as TestResult);
      else setProblems(problemsOf(r));
    } catch (e: any) {
      setProblems([e?.message ?? "The test could not reach the server."]);
    } finally { setBusy(""); }
  }

  async function save(enabled: boolean) {
    const local = localProblems();
    setProblems(local);
    if (local.length) return;
    setBusy("save");
    try {
      const r = existing
        ? await send(`/api/sso-configs/${existing.id}`, "PUT", payload(enabled))
        : await send("/api/sso-configs", "POST", { id, protocol: connector.protocol, ...payload(enabled) });
      if (!r.ok) { setProblems(problemsOf(r)); return; }
      const w: string[] = Array.isArray(r.json?.warnings) ? r.json.warnings : [];
      setWarnings(w);
      toast({
        title: enabled ? `${connector.name} sign-in is on` : `${connector.name} saved (off)`,
        description: enabled ? `The login page now shows "Sign in with ${connector.buttonLabel}".` : "Turn it on from the list when you are ready.",
      });
      onSaved();
      if (w.length === 0) onClose();
    } catch (e: any) {
      setProblems([e?.message ?? "The save could not reach the server."]);
    } finally { setBusy(""); }
  }

  const httpsProblem = !originIsAcceptable(origin);

  return (
    <Dialog open onOpenChange={(o) => { if (!o) onClose(); }}>
      <DialogContent className="max-h-[90vh] max-w-2xl overflow-y-auto" data-testid={`connector-wizard-${connector.id}`}>
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2"><PlugZap className="h-5 w-5" /> Connect {connector.name}</DialogTitle>
          <DialogDescription>
            {existing && !sameProvider
              ? `This replaces the ${ssoConnector(connectorForConfig(existing))?.name ?? "current"} connector — an organisation signs in through one ${connector.protocol.toUpperCase()} provider. The redirect address stays the same.`
              : connector.summary}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-6 text-sm">
          <section className="space-y-2">
            <h3 className="font-semibold">1. Register ExSIEM in {connector.consoleName}</h3>
            {httpsProblem && (
              <Alert variant="destructive" data-testid="alert-redirect-not-https">
                <AlertTriangle className="h-4 w-4" />
                <AlertDescription>
                  {connector.name} only sends people back to an https address, and you are using {origin}.
                  Open ExSIEM at its https address, or set <code>PUBLIC_BASE_URL</code> in the server's .env and restart, then come back here.
                </AlertDescription>
              </Alert>
            )}
            <ol className="list-decimal space-y-1.5 pl-5">
              {connector.steps.map((s, i) => <li key={i}><Step text={s} values={{ redirectUri, entityId }} /></li>)}
            </ol>
            {connector.consoleUrl && (
              <a href={connector.consoleUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-primary underline-offset-2 hover:underline">
                Open {connector.consoleName} <ExternalLink className="h-3.5 w-3.5" />
              </a>
            )}
          </section>

          <section className="space-y-3">
            <h3 className="font-semibold">2. Paste what {connector.consoleName} gave you</h3>
            {connector.fields.map((f) => (
              <div key={f.key} className="space-y-1">
                <Label htmlFor={`field-${f.key}`}>{f.label}</Label>
                {f.multiline ? (
                  <Textarea
                    id={`field-${f.key}`} rows={4} className="font-mono text-xs"
                    value={values[f.key] ?? ""} placeholder={f.placeholder}
                    onChange={(e) => setValues((v) => ({ ...v, [f.key]: e.target.value }))}
                    data-testid={`input-${f.key}`}
                  />
                ) : (
                  <Input
                    id={`field-${f.key}`} type={f.secret ? "password" : "text"} autoComplete="off"
                    value={values[f.key] ?? ""}
                    placeholder={f.secret && keepSecret ? "Leave blank to keep the saved secret" : f.placeholder}
                    onChange={(e) => setValues((v) => ({ ...v, [f.key]: e.target.value }))}
                    data-testid={`input-${f.key}`}
                  />
                )}
                {f.help && <p className="text-xs text-muted-foreground">{f.help}</p>}
              </div>
            ))}
          </section>

          <section className="space-y-3">
            <h3 className="font-semibold">3. Who can sign in</h3>
            <div className="space-y-1">
              <Label htmlFor="field-domains">Allowed email domains{connector.requiresDomains || jit ? "" : " (optional)"}</Label>
              <Input
                id="field-domains" value={domains} placeholder="example.com, example.co.uk"
                onChange={(e) => setDomains(e.target.value)} data-testid="input-domains"
              />
              <p className="text-xs text-muted-foreground">
                Only people whose email is on one of these domains can sign in.
                {connector.id === "google" && " For Google this must be your Workspace domain: personal Google accounts are refused even on that domain."}
              </p>
            </div>
            <div className="flex items-center justify-between gap-4 rounded-md border p-3">
              <div>
                <p className="font-medium">Create an account the first time someone signs in</p>
                <p className="text-xs text-muted-foreground">Off: only people who already have an ExSIEM account can use {connector.buttonLabel} sign-in.</p>
              </div>
              <Switch checked={jit} onCheckedChange={setJit} data-testid="switch-jit" />
            </div>
            {jit && (
              <div className="space-y-1">
                <Label>Role for new accounts</Label>
                <Select value={defaultRole} onValueChange={setDefaultRole}>
                  <SelectTrigger className="w-56" data-testid="select-default-role"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {NEW_USER_ROLES.map((r) => <SelectItem key={r.value} value={r.value}>{r.label}</SelectItem>)}
                  </SelectContent>
                </Select>
                <p className="text-xs text-muted-foreground">Sign-in never creates an admin; promote people under Users afterwards, or by group below.</p>
              </div>
            )}
            <div className="space-y-2">
              <Label>Roles from groups{connector.groups.supported ? " (optional)" : ""}</Label>
              <p className="text-xs text-muted-foreground">{connector.groups.help}</p>
              {connector.groups.supported && (
                <>
                  {groups.map((g, i) => (
                    <div key={i} className="flex items-center gap-2">
                      <Input
                        value={g.group} placeholder={connector.groups.label}
                        onChange={(e) => setGroups((gs) => gs.map((x, j) => (j === i ? { ...x, group: e.target.value } : x)))}
                        data-testid={`input-group-${i}`}
                      />
                      <Select value={g.role} onValueChange={(role) => setGroups((gs) => gs.map((x, j) => (j === i ? { ...x, role } : x)))}>
                        <SelectTrigger className="w-44"><SelectValue /></SelectTrigger>
                        <SelectContent>{GROUP_ROLES.map((r) => <SelectItem key={r.value} value={r.value}>{r.label}</SelectItem>)}</SelectContent>
                      </Select>
                      <Button type="button" variant="ghost" size="icon" title="Remove" onClick={() => setGroups((gs) => gs.filter((_, j) => j !== i))}>
                        <Trash2 className="h-4 w-4" />
                      </Button>
                    </div>
                  ))}
                  <Button type="button" variant="outline" size="sm" onClick={() => setGroups((gs) => [...gs, { group: "", role: "analyst" }])} data-testid="button-add-group">
                    <Plus className="mr-1 h-4 w-4" /> Add a group
                  </Button>
                </>
              )}
            </div>
          </section>

          {problems.length > 0 && (
            <Alert variant="destructive" data-testid="wizard-problems">
              <AlertDescription>
                <ul className="list-disc space-y-1 pl-4">{problems.map((p, i) => <li key={i}>{p}</li>)}</ul>
              </AlertDescription>
            </Alert>
          )}
          {warnings.length > 0 && (
            <Alert data-testid="wizard-warnings">
              <AlertTriangle className="h-4 w-4" />
              <AlertDescription>
                <p className="font-medium">Saved. Before you close this:</p>
                <ul className="list-disc space-y-1 pl-4">{warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
              </AlertDescription>
            </Alert>
          )}
          {test && (
            <div className="space-y-1 rounded-md border p-3" data-testid="wizard-test-result">
              <p className="flex items-center gap-2 font-medium">
                {test.success ? <CheckCircle className="h-4 w-4 text-green-500" /> : <XCircle className="h-4 w-4 text-red-500" />}
                {test.message}
              </p>
              <ul className="space-y-0.5 text-xs">
                {test.checks.map((c, i) => (
                  <li key={i} className="flex gap-2">
                    {c.ok ? <CheckCircle className="mt-0.5 h-3 w-3 shrink-0 text-green-500" /> : <XCircle className="mt-0.5 h-3 w-3 shrink-0 text-red-500" />}
                    <span>{c.detail}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>

        <DialogFooter className="gap-2 sm:gap-2">
          <Button type="button" variant="outline" onClick={() => void runTest()} disabled={!!busy} data-testid="button-test-connector">
            {busy === "test" && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Test connection
          </Button>
          <Button type="button" variant="outline" onClick={() => void save(false)} disabled={!!busy} data-testid="button-save-off">
            Save, keep off
          </Button>
          <Button type="button" onClick={() => void save(true)} disabled={!!busy} data-testid="button-save-on">
            {busy === "save" && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Save and turn on
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ── SCIM provisioning ─────────────────────────────────────────────────────────

interface ScimToken { id: string; name: string; maxRole: string; tokenPrefix: string; createdAt: string; lastUsedAt: string | null; revokedAt: string | null }

function ScimCard() {
  const { toast } = useToast();
  const qc = useQueryClient();
  const { data: status } = useQuery<{ enabled: boolean; baseUrl: string; source?: "database" | "env" | "none"; canToggle?: boolean }>({
    queryKey: ["/api/scim/status"],
    queryFn: () => apiJson("/api/scim/status"),
    retry: false,
  });
  const { data: tokens } = useQuery<ScimToken[]>({
    queryKey: ["/api/scim/tokens"],
    queryFn: () => apiJson("/api/scim/tokens"),
    enabled: !!status?.enabled,
    retry: false,
  });
  const [name, setName] = useState("Microsoft Entra ID");
  const [ceiling, setCeiling] = useState("analyst");
  const [minted, setMinted] = useState<string | null>(null);

  const create = useMutation({
    mutationFn: () => apiJson<{ token: string }>("/api/scim/tokens", "POST", { name, maxRole: ceiling }),
    onSuccess: (r) => { setMinted(r?.token ?? null); void qc.invalidateQueries({ queryKey: ["/api/scim/tokens"] }); },
    onError: (e: any) => toast({ title: "Could not create the token", description: e?.message, variant: "destructive" }),
  });
  const revoke = useMutation({
    mutationFn: (id: string) => apiJson(`/api/scim/tokens/${id}`, "DELETE"),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["/api/scim/tokens"] }); },
    onError: (e: any) => toast({ title: "Could not revoke the token", description: e?.message, variant: "destructive" }),
  });

  const toggle = useMutation({
    mutationFn: (enabled: boolean) => apiJson("/api/scim/status", "PUT", { enabled }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["/api/scim/status"] }); },
    onError: (e: any) => toast({ title: "Could not change SCIM", description: e?.message, variant: "destructive" }),
  });

  const live = (tokens ?? []).filter((t) => !t.revokedAt);
  return (
    <Card data-testid="card-scim">
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><UserPlus className="h-5 w-5" /> Create and deactivate accounts automatically (SCIM)</CardTitle>
        <CardDescription>
          Microsoft Entra ID and Okta can add people to ExSIEM when you assign them, and deactivate them when they leave — no LDAP needed.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {status && (
          <div className="flex items-center justify-between gap-4 rounded-md border p-3">
            <div>
              <p className="font-medium">Automatic provisioning {status.enabled ? "is on" : "is off"}</p>
              <p className="text-xs text-muted-foreground">
                {status.source === "env"
                  ? "On because the server's .env sets SCIM_ENABLED=true."
                  : status.canToggle
                    ? "Applies to the whole server, straight away."
                    : "A superadmin can turn this on."}
              </p>
            </div>
            <Switch
              checked={status.enabled} disabled={!status.canToggle || toggle.isPending}
              onCheckedChange={(v) => toggle.mutate(v)} data-testid="switch-scim"
            />
          </div>
        )}
        {!status ? (
          <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
        ) : !status.enabled ? (
          <p className="text-muted-foreground" data-testid="text-scim-off">
            Turn it on, then this card gives you the URL and token to paste into Entra or Okta.
          </p>
        ) : (
          <>
            <ol className="list-decimal space-y-1 pl-5">
              <li><strong>Entra:</strong> Enterprise applications → your ExSIEM app → Provisioning → Automatic. <strong>Okta:</strong> your ExSIEM app → Provisioning → SCIM, header auth (Bearer).</li>
              <li>Tenant / base URL: <CopyValue value={status.baseUrl} testId="scim-base-url" /></li>
              <li>Secret token: create one below. People it creates get at most the role you choose here.</li>
            </ol>
            <div className="flex flex-wrap items-end gap-2">
              <div className="space-y-1">
                <Label htmlFor="scim-name">Token name</Label>
                <Input id="scim-name" className="w-56" value={name} onChange={(e) => setName(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label>Highest role it may give</Label>
                <Select value={ceiling} onValueChange={setCeiling}>
                  <SelectTrigger className="w-44"><SelectValue /></SelectTrigger>
                  <SelectContent>{GROUP_ROLES.map((r) => <SelectItem key={r.value} value={r.value}>{r.label}</SelectItem>)}</SelectContent>
                </Select>
              </div>
              <Button type="button" onClick={() => create.mutate()} disabled={create.isPending || !name.trim()} data-testid="button-create-scim-token">
                {create.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Create token
              </Button>
            </div>
            {minted && (
              <Alert data-testid="scim-token-once">
                <AlertDescription className="space-y-1">
                  <p>Copy it now — it is shown once and only its prefix is kept.</p>
                  <CopyValue value={minted} />
                </AlertDescription>
              </Alert>
            )}
            {live.length > 0 && (
              <ul className="divide-y rounded-md border">
                {live.map((t) => (
                  <li key={t.id} className="flex items-center justify-between gap-2 px-3 py-2">
                    <span>
                      <span className="font-medium">{t.name}</span>{" "}
                      <span className="text-xs text-muted-foreground">
                        {t.tokenPrefix} · up to {t.maxRole} · {t.lastUsedAt ? `last used ${formatDateTime(t.lastUsedAt)}` : "never used"}
                      </span>
                    </span>
                    <Button type="button" variant="ghost" size="sm" onClick={() => revoke.mutate(t.id)} disabled={revoke.isPending}>Revoke</Button>
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}

// ── On-premises directory (LDAP) ──────────────────────────────────────────────

interface LdapView {
  source: "database" | "env" | "none";
  host?: string; port?: number; useSsl?: boolean; baseDn?: string; bindDn?: string;
  userFilter?: string; emailAttr?: string; firstNameAttr?: string; lastNameAttr?: string; groupAttr?: string;
  adminGroupDn?: string; analystGroupDn?: string;
  bindPasswordSet: boolean;
  problem?: string | null;
}

type LdapForm = {
  host: string; port: string; useSsl: boolean; baseDn: string; bindDn: string; bindPassword: string;
  userFilter: string; emailAttr: string; firstNameAttr: string; lastNameAttr: string; groupAttr: string;
  adminGroupDn: string; analystGroupDn: string;
};

// Active Directory's own attribute names. Other directories differ only in the
// advanced fields, which most admins never open.
const AD_DEFAULTS = { userFilter: "(objectClass=user)", emailAttr: "mail", firstNameAttr: "givenName", lastNameAttr: "sn", groupAttr: "memberOf" };

function formFrom(v: LdapView | undefined): LdapForm {
  return {
    host: v?.host ?? "", port: v?.port ? String(v.port) : "", useSsl: v?.useSsl ?? false,
    baseDn: v?.baseDn ?? "", bindDn: v?.bindDn ?? "", bindPassword: "",
    userFilter: v?.userFilter ?? AD_DEFAULTS.userFilter, emailAttr: v?.emailAttr ?? AD_DEFAULTS.emailAttr,
    firstNameAttr: v?.firstNameAttr ?? AD_DEFAULTS.firstNameAttr, lastNameAttr: v?.lastNameAttr ?? AD_DEFAULTS.lastNameAttr,
    groupAttr: v?.groupAttr ?? AD_DEFAULTS.groupAttr, adminGroupDn: v?.adminGroupDn ?? "", analystGroupDn: v?.analystGroupDn ?? "",
  };
}

function LdapCard({ canEdit }: { canEdit: boolean }) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const { data: view } = useQuery<LdapView>({
    queryKey: ["/api/ldap/config"],
    queryFn: () => apiJson("/api/ldap/config"),
    retry: false,
  });
  const [form, setForm] = useState<LdapForm>(() => formFrom(undefined));
  const [loadedFrom, setLoadedFrom] = useState<string>("");
  useEffect(() => {
    // Refill the form when the saved settings change, not on every refetch.
    const sig = JSON.stringify(view ?? null);
    if (view && sig !== loadedFrom) { setForm(formFrom(view)); setLoadedFrom(sig); }
  }, [view, loadedFrom]);
  const [problems, setProblems] = useState<string[]>([]);
  const [busy, setBusy] = useState<"" | "test" | "save" | "sync" | "clear">("");
  const [syncResult, setSyncResult] = useState<any>(null);
  const set = (k: keyof LdapForm) => (e: { target: { value: string } }) => setForm((f) => ({ ...f, [k]: e.target.value }));

  const body = () => ({ ...form, port: form.port ? Number(form.port) : undefined });
  const passwordKept = !form.bindPassword && !!view?.bindPasswordSet;
  const refresh = () => void qc.invalidateQueries({ queryKey: ["/api/ldap/config"] });

  async function test() {
    setBusy("test"); setProblems([]);
    try {
      const r = await send("/api/ldap/test", "POST", { ...body(), port: form.port ? Number(form.port) : (form.useSsl ? 636 : 389) });
      const msg = String(r.json?.message ?? (r.ok ? "Connected" : `The server answered ${r.status}.`));
      toast(r.ok && r.json?.success
        ? { title: "Connected to the directory", description: r.json?.userCount !== undefined ? `${msg} (${r.json.userCount} people found).` : msg }
        : { title: "Could not connect", description: msg, variant: "destructive" });
    } finally { setBusy(""); }
  }

  async function save() {
    setBusy("save"); setProblems([]);
    try {
      const r = await send("/api/ldap/config", "PUT", body());
      if (!r.ok) { setProblems(problemsOf(r)); return; }
      toast({ title: "Directory saved", description: "It is used from now on — no restart needed." });
      refresh();
    } finally { setBusy(""); }
  }

  async function sync() {
    setBusy("sync");
    try {
      // An empty body means "the connection in force"; naming a port or host
      // here would ask the server for a password the page does not send.
      const r = await send("/api/ldap/sync", "POST", {});
      if (!r.ok) { toast({ title: "Sync did not run", description: problemsOf(r).join(" "), variant: "destructive" }); return; }
      setSyncResult(r.json);
      const errors: string[] = Array.isArray(r.json?.errors) ? r.json.errors : [];
      toast(errors.length > 0
        ? { title: `LDAP sync finished with ${errors.length} error${errors.length === 1 ? "" : "s"}`, description: errors[0], variant: "destructive" }
        : { title: "LDAP sync complete", description: `${r.json?.synced ?? 0} people synced (${r.json?.created ?? 0} created, ${r.json?.updated ?? 0} updated).` });
    } finally { setBusy(""); }
  }

  async function clear() {
    setBusy("clear");
    try {
      const r = await send("/api/ldap/config", "DELETE");
      if (!r.ok) { toast({ title: "Could not remove it", description: problemsOf(r).join(" "), variant: "destructive" }); return; }
      setLoadedFrom("");
      refresh();
    } finally { setBusy(""); }
  }

  const field = (k: keyof LdapForm, label: string, placeholder: string, help?: string, type = "text") => (
    <div className="space-y-1">
      <Label htmlFor={`ldap-${k}`}>{label}</Label>
      <Input
        id={`ldap-${k}`} type={type} autoComplete="off" disabled={!canEdit}
        value={form[k] as string} placeholder={placeholder} onChange={set(k)} data-testid={`input-ldap-${k}`}
      />
      {help && <p className="text-xs text-muted-foreground">{help}</p>}
    </div>
  );

  return (
    <CardContent className="space-y-4 text-sm">
      {view?.source === "env" && (
        <Alert data-testid="alert-ldap-env">
          <AlertDescription>
            This server is using the <code>LDAP_*</code> settings from its <code>.env</code>. Save here to manage the directory from
            this page instead; the saved settings take over at once.
          </AlertDescription>
        </Alert>
      )}
      {view?.problem && (
        <Alert variant="destructive"><AlertDescription>{view.problem}</AlertDescription></Alert>
      )}
      {!canEdit && (
        <p className="text-muted-foreground" data-testid="text-ldap-superadmin">
          The directory connection applies to the whole server, so only a superadmin can change it or run a sync.
        </p>
      )}

      <div className="grid gap-3 sm:grid-cols-[1fr_8rem]">
        {field("host", "Directory server", "dc01.corp.example.com")}
        {field("port", "Port", form.useSsl ? "636" : "389")}
      </div>
      <div className="flex items-center justify-between gap-4 rounded-md border p-3">
        <div>
          <p className="font-medium">Use LDAPS (encrypted)</p>
          <p className="text-xs text-muted-foreground">Recommended. Without it the service account's password crosses the network in clear text.</p>
        </div>
        <Switch checked={form.useSsl} disabled={!canEdit} onCheckedChange={(v) => setForm((f) => ({ ...f, useSsl: v }))} data-testid="switch-ldap-ssl" />
      </div>
      {field("baseDn", "Where to look for people (base DN)", "DC=corp,DC=example,DC=com")}
      {field("bindDn", "Service account (bind DN)", "CN=exsiem-svc,OU=Service Accounts,DC=corp,DC=example,DC=com",
        "A read-only account. ExSIEM never writes to the directory.")}
      {field("bindPassword", "Service account password", passwordKept ? "Leave blank to keep the saved password" : "", undefined, "password")}

      <Collapsible>
        <CollapsibleTrigger className="flex items-center gap-1 text-xs text-primary" data-testid="toggle-ldap-advanced">
          <ChevronDown className="h-3.5 w-3.5" /> Groups and attribute names (Active Directory defaults are filled in)
        </CollapsibleTrigger>
        <CollapsibleContent className="mt-3 space-y-3">
          {field("adminGroupDn", "Group whose members become admins (optional)", "CN=ExSIEM-Admins,OU=Groups,DC=corp,DC=example,DC=com")}
          {field("analystGroupDn", "Group whose members become analysts (optional)", "CN=ExSIEM-Analysts,OU=Groups,DC=corp,DC=example,DC=com")}
          {field("userFilter", "Which entries are people", AD_DEFAULTS.userFilter)}
          <div className="grid gap-3 sm:grid-cols-2">
            {field("emailAttr", "Email attribute", AD_DEFAULTS.emailAttr)}
            {field("groupAttr", "Group attribute", AD_DEFAULTS.groupAttr)}
            {field("firstNameAttr", "First name attribute", AD_DEFAULTS.firstNameAttr)}
            {field("lastNameAttr", "Last name attribute", AD_DEFAULTS.lastNameAttr)}
          </div>
        </CollapsibleContent>
      </Collapsible>

      {problems.length > 0 && (
        <Alert variant="destructive" data-testid="ldap-problems">
          <AlertDescription><ul className="list-disc space-y-1 pl-4">{problems.map((p, i) => <li key={i}>{p}</li>)}</ul></AlertDescription>
        </Alert>
      )}

      {canEdit && (
        <div className="flex flex-wrap items-center gap-2 border-t pt-4">
          <Button type="button" variant="outline" onClick={() => void test()} disabled={!!busy} data-testid="button-ldap-test">
            {busy === "test" && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Test connection
          </Button>
          <Button type="button" onClick={() => void save()} disabled={!!busy} data-testid="button-ldap-save">
            {busy === "save" && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Save
          </Button>
          <Button type="button" variant="outline" onClick={() => void sync()} disabled={!!busy || view?.source === "none"} data-testid="button-ldap-sync">
            {busy === "sync" ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Users className="mr-2 h-4 w-4" />} Sync people now
          </Button>
          {view?.source === "database" && (
            <Button type="button" variant="ghost" onClick={() => void clear()} disabled={!!busy} data-testid="button-ldap-clear">
              Remove saved settings
            </Button>
          )}
        </div>
      )}

      <Dialog open={!!syncResult} onOpenChange={(o) => { if (!o) setSyncResult(null); }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2"><Users className="h-5 w-5" /> Directory sync</DialogTitle>
          </DialogHeader>
          {syncResult && (
            <div className="space-y-2 text-sm" data-testid="ldap-sync-result">
              <p className="flex items-center gap-2">
                <CheckCircle className="h-4 w-4 text-green-500" />
                {syncResult.synced ?? 0} synced · {syncResult.created ?? 0} created · {syncResult.updated ?? 0} updated
              </p>
              {Array.isArray(syncResult.errors) && syncResult.errors.length > 0 && (
                <ul className="list-disc space-y-1 pl-4 text-destructive">{syncResult.errors.map((e: string, i: number) => <li key={i}>{e}</li>)}</ul>
              )}
            </div>
          )}
        </DialogContent>
      </Dialog>
    </CardContent>
  );
}

// ── The page ──────────────────────────────────────────────────────────────────

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function SsoConfig({ embedded = false }: { embedded?: boolean } = {}) {
  // The directory connection is deployment-wide: superadmin only (2.1405.0).
  const { role } = useRole();
  const canEditLdap = role === "superadmin";
  const { toast } = useToast();
  const qc = useQueryClient();

  const { data: list, isLoading, refetch } = useQuery<ConnectorList>({
    queryKey: ["/api/sso-configs"],
    queryFn: async () => {
      const r = await send("/api/sso-configs", "GET");
      // 503 still describes the environment fallback and why storage is unavailable.
      if (r.ok || r.status === 503) return r.json as ConnectorList;
      throw new Error(problemsOf(r)[0]);
    },
    retry: false,
  });
  const configs = list?.configs ?? [];
  const publicOrigin = list?.publicOrigin ?? "";

  const [wizard, setWizard] = useState<SsoConnectorId | null>(null);
  const [removing, setRemoving] = useState<StoredConnector | null>(null);
  const [testing, setTesting] = useState<string | null>(null);

  // ?provider=okta|azure|duo from the Roles page opens that provider's setup.
  const providerParam = (typeof window !== "undefined" ? new URLSearchParams(window.location.search).get("provider") : "") || "";
  // Only once the list is in: the wizard must know whether it is editing the
  // stored row, or it would show a redirect URI for a connector it never saves.
  const [hintOpened, setHintOpened] = useState(false);
  useEffect(() => {
    const hinted = PROVIDER_HINTS[providerParam.toLowerCase()];
    if (hinted && list && !hintOpened) { setHintOpened(true); setWizard(hinted); }
  }, [providerParam, list, hintOpened]);

  const existingFor = (id: SsoConnectorId): StoredConnector | null => {
    const protocol = ssoConnector(id)!.protocol;
    return configs.find((c) => c.protocol === protocol) ?? null;
  };
  const wizardConnector = useMemo(() => (wizard ? ssoConnector(wizard) : undefined), [wizard]);

  const refresh = () => { void refetch(); void qc.invalidateQueries({ queryKey: ["/api/auth/sso/providers"] }); };

  async function setEnabled(c: StoredConnector, enabled: boolean) {
    const r = await send(`/api/sso-configs/${c.id}`, "PATCH", { enabled });
    if (!r.ok) {
      toast({ title: enabled ? "Could not turn it on" : "Could not turn it off", description: problemsOf(r).join(" "), variant: "destructive" });
      return;
    }
    refresh();
  }

  async function testStored(c: StoredConnector) {
    setTesting(c.id);
    try {
      const r = await send(`/api/sso-configs/${c.id}/test`, "POST", {});
      const res = r.json as TestResult | null;
      toast(r.ok && res?.success
        ? { title: "Connection works", description: res.message }
        : { title: "Connection test failed", description: res?.checks?.filter((x) => !x.ok).map((x) => x.detail).join(" ") || problemsOf(r).join(" "), variant: "destructive" });
    } finally { setTesting(null); }
  }

  async function remove(c: StoredConnector) {
    const r = await send(`/api/sso-configs/${c.id}`, "DELETE");
    if (!r.ok) toast({ title: "Could not remove it", description: problemsOf(r).join(" "), variant: "destructive" });
    setRemoving(null);
    refresh();
  }

  return (
    <RoleGuard minimum="admin" fallback="page">
      <div>
        {!embedded && <SIEMNavigation title="Single sign-on" icon={Key} />}

        <div className="container mx-auto space-y-6 px-4 py-6">
          <div>
            <h2 className="text-2xl font-bold text-foreground">Single sign-on</h2>
            <p className="text-sm text-muted-foreground">
              Let people sign in with the work account they already have. Pick your provider, paste what it gives you, and turn it on.
            </p>
          </div>

          {list?.schemaError && (
            <Alert variant="destructive">
              <AlertDescription>{list.message} ({list.schemaError})</AlertDescription>
            </Alert>
          )}
          {(list?.envFallback ?? []).length > 0 && (
            <Alert data-testid="alert-env-fallback">
              <AlertDescription>
                This server also has {list!.envFallback.map((e) => e.protocol.toUpperCase()).join(" and ")} sign-in set in its environment
                (<code>SAML_*</code> / <code>OIDC_*</code>). It serves this organisation until you connect a provider of the same kind here.
              </AlertDescription>
            </Alert>
          )}

          {/* Connected providers */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2"><Key className="h-5 w-5" /> Connected providers</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              {isLoading ? (
                <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
              ) : configs.length === 0 ? (
                <p className="text-sm text-muted-foreground" data-testid="text-no-connectors">No provider connected yet — choose one below.</p>
              ) : (
                configs.map((c) => {
                  const conn = ssoConnector(connectorForConfig(c))!;
                  return (
                    <div key={c.id} className="flex flex-col gap-3 rounded-md border p-3 sm:flex-row sm:items-center sm:justify-between" data-testid={`connector-${c.id}`}>
                      <div className="min-w-0 space-y-1">
                        <p className="flex items-center gap-2 font-medium">
                          {conn.name}
                          {c.enabled
                            ? <Badge className="bg-green-600 text-zinc-50">On</Badge>
                            : <Badge variant="secondary">Off</Badge>}
                        </p>
                        <p className="text-xs text-muted-foreground">
                          Login button: “Sign in with {c.displayName || conn.buttonLabel}”
                          {c.allowedEmailDomains.length > 0 && ` · ${c.allowedEmailDomains.join(", ")}`}
                          {c.jitProvisioning ? ` · new people join as ${c.defaultRole ?? "viewer"}` : " · existing accounts only"}
                        </p>
                        {c.endpoints?.callbackUrl && (
                          <p className="text-xs text-muted-foreground">Redirect URI: <CopyValue value={c.endpoints.callbackUrl} /></p>
                        )}
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        <Switch checked={c.enabled} onCheckedChange={(v) => void setEnabled(c, v)} title={c.enabled ? "Turn off" : "Turn on"} data-testid={`switch-enabled-${c.id}`} />
                        <Button variant="outline" size="sm" onClick={() => void testStored(c)} disabled={testing === c.id}>
                          {testing === c.id ? <Loader2 className="mr-1 h-4 w-4 animate-spin" /> : null} Test
                        </Button>
                        <Button variant="outline" size="sm" onClick={() => setWizard(conn.id)} data-testid={`button-edit-${c.id}`}>
                          <Pencil className="mr-1 h-4 w-4" /> Edit
                        </Button>
                        <Button variant="ghost" size="icon" title="Remove" onClick={() => setRemoving(c)}>
                          <Trash2 className="h-4 w-4" />
                        </Button>
                      </div>
                    </div>
                  );
                })
              )}
            </CardContent>
          </Card>

          {/* Connect a provider */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2"><PlugZap className="h-5 w-5" /> Connect a provider</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {SSO_CONNECTORS.map((conn) => {
                  const existing = existingFor(conn.id);
                  const isCurrent = !!existing && connectorForConfig(existing) === conn.id;
                  return (
                    <button
                      key={conn.id} type="button" onClick={() => setWizard(conn.id)}
                      className="rounded-md border p-4 text-left transition-colors hover:border-primary hover:bg-muted/50"
                      data-testid={`tile-${conn.id}`}
                    >
                      <p className="font-medium">{conn.name}</p>
                      <p className="mt-1 text-xs text-muted-foreground">{conn.summary}</p>
                      <p className="mt-2 text-xs text-muted-foreground">
                        {isCurrent
                          ? "Connected — click to change"
                          : existing
                            ? `Replaces ${ssoConnector(connectorForConfig(existing))?.name}`
                            : `You paste: ${conn.fields.map((f) => f.label).join(", ")}`}
                      </p>
                    </button>
                  );
                })}
              </div>
            </CardContent>
          </Card>

          <ScimCard />

          {/* On-premises directory */}
          <Collapsible>
            <Card>
              <CardHeader>
                <CollapsibleTrigger className="flex w-full items-center justify-between text-left" data-testid="toggle-ldap">
                  <CardTitle className="flex items-center gap-2"><Server className="h-5 w-5" /> On-premises Active Directory / LDAP</CardTitle>
                  <ChevronDown className="h-4 w-4" />
                </CollapsibleTrigger>
                <CardDescription>For a directory that is not in the cloud: imports people and their groups. Entra ID, Google and Okta use the connectors above instead.</CardDescription>
              </CardHeader>
              <CollapsibleContent>
                <LdapCard canEdit={canEditLdap} />
              </CollapsibleContent>
            </Card>
          </Collapsible>
        </div>

        {wizardConnector && (
          <ConnectorWizard
            key={`${wizardConnector.id}:${existingFor(wizardConnector.id)?.id ?? "new"}`}
            connector={wizardConnector}
            existing={existingFor(wizardConnector.id)}
            publicOrigin={publicOrigin}
            onClose={() => setWizard(null)}
            onSaved={refresh}
          />
        )}

        <AlertDialog open={!!removing} onOpenChange={(o) => { if (!o) setRemoving(null); }}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Remove this provider?</AlertDialogTitle>
              <AlertDialogDescription>
                People stop seeing its sign-in button at once. Their ExSIEM accounts stay; anyone without a password or passkey
                will need one to sign in.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Keep it</AlertDialogCancel>
              <AlertDialogAction onClick={() => removing && void remove(removing)} data-testid="button-confirm-remove">Remove</AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>

      </div>
    </RoleGuard>
  );
}
