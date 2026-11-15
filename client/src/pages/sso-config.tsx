import { useState } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { useRole } from "@/hooks/useRole";
import { apiJson, apiRequest, tenantHeaders } from "@/lib/queryClient";
import {
  Key, CheckCircle, XCircle, Loader2, RefreshCw, ExternalLink, Server, Users,
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";
import { RoleGuard } from "@/components/RoleGuard";

const ENV_VARS = [
  { name: "SAML_ENABLED",      description: "Set to 'true' to enable SAML SSO" },
  { name: "SAML_ENTRY_POINT",  description: "IdP SSO URL (e.g. https://idp.example.com/sso)" },
  { name: "SAML_ISSUER",       description: "SP Entity ID / Issuer (e.g. https://your-siem.example.com)" },
  { name: "SAML_CALLBACK_URL", description: "SP Assertion Consumer Service URL" },
  { name: "SAML_CERT",         description: "IdP signing certificate (PEM, no headers)" },
];

const LDAP_ENV_VARS = [
  { name: "LDAP_ENABLED",  description: "Set to 'true' to enable LDAP sync" },
  { name: "LDAP_HOST",     description: "LDAP server hostname" },
  { name: "LDAP_PORT",     description: "LDAP server port (default: 389 / 636 for LDAPS)" },
  { name: "LDAP_BIND_DN",  description: "Bind DN for authentication" },
  { name: "LDAP_BIND_PW",  description: "Bind password" },
  { name: "LDAP_BASE_DN",  description: "Base DN for user search" },
];

// Enterprise IdPs the Roles/Access page links here to configure. Okta, Azure AD/Entra,
// and Duo all federate into ExSIEM as SAML (or OIDC) identity providers, so the SAML_*
// settings below ARE their setup — this surface, not a separate per-provider wizard.
const PROVIDER_INFO: Record<string, { name: string; note: string }> = {
  okta: { name: "Okta", note: "Okta connects to ExSIEM as a SAML identity provider. Create a SAML app integration in the Okta Admin console, then set the SAML_* settings below to Okta's SSO URL, issuer/audience, and signing certificate." },
  azure: { name: "Microsoft Azure AD / Entra ID", note: "Azure AD / Entra ID connects as a SAML identity provider. Register an Enterprise Application (SAML-based sign-on) in Azure, then set the SAML_* settings below to the Azure login URL, identifier (Entity ID), and Base64 signing certificate." },
  duo: { name: "Cisco Duo", note: "Duo Single Sign-On acts as a SAML identity provider with Duo MFA layered in. Create a SAML application in the Duo Admin Panel, then set the SAML_* settings below to Duo's SSO URL, entity ID, and certificate." },
};

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function SsoConfig({ embedded = false }: { embedded?: boolean } = {}) {
  // LDAP sync copies users from the deployment-wide directory: superadmin only (2.1405.0).
  const { role } = useRole();
  const canSyncLdap = role === "superadmin";
  const [ldapDialogOpen, setLdapDialogOpen] = useState(false);
  const [ldapResult, setLdapResult] = useState<any>(null);
  const { toast } = useToast();

  // Provider hint passed from the Access page's Configure Okta/Duo/Azure buttons
  // (?provider=okta|azure|duo) — shows provider-specific setup guidance for the same
  // SAML settings below.
  const providerParam = (typeof window !== "undefined" ? new URLSearchParams(window.location.search).get("provider") : "") || "";
  const providerInfo = PROVIDER_INFO[providerParam.toLowerCase()];

  // Probe SAML state via a status endpoint that always returns 200. This
  // avoids the browser logging a cosmetic 404 for the metadata endpoint on
  // every /sso-config visit when SAML is unconfigured (the common case).
  const { data: status, isLoading: metaLoading, refetch } = useQuery<{ enabled: boolean }>({
    queryKey: ["/api/auth/saml/status"],
    queryFn: async () => {
      const res = await apiRequest("/api/auth/saml/status", "GET");
      return res.json();
    },
    retry: false,
    staleTime: 60_000,
  });

  const samlEnabled = !!status?.enabled;

  // Only fetch the SP metadata XML once SAML is confirmed enabled, so the
  // 404-on-disabled path is never exercised from the browser.
  const { data: metadataRaw } = useQuery<string>({
    queryKey: ["/api/auth/saml/metadata"],
    enabled: samlEnabled,
    queryFn: async () => {
      // Raw on purpose: an unconfigured SP has no metadata, and that is not an
      // error state. Tenant-scoped because SAML config is per tenant.
      const res = await fetch("/api/auth/saml/metadata", { credentials: "include", headers: tenantHeaders() });
      if (!res.ok) return "";
      return res.text();
    },
    retry: false,
    staleTime: 60_000,
  });

  const ldapSyncMutation = useMutation({
    mutationFn: () =>
      apiJson("/api/ldap/sync", "POST", {
        baseDn: "",
        userFilter: "(objectClass=person)",
        groupMap: {},
        host: "",
        port: 389,
        bindDn: "",
        bindPassword: "",
      }),
    onSuccess: (data: any) => {
      setLdapResult(data);
      setLdapDialogOpen(true);
      // A 200 can carry errors (connect/bind failures are reported, not thrown):
      // say so instead of "Sync completed".
      const errors: string[] = Array.isArray(data?.errors) ? data.errors : [];
      toast(errors.length > 0
        ? { title: `LDAP sync finished with ${errors.length} error${errors.length === 1 ? "" : "s"}`, description: errors[0], variant: "destructive" }
        : { title: "LDAP sync complete", description: `${data?.synced ?? 0} users synced (${data?.created ?? 0} created, ${data?.updated ?? 0} updated).` });
    },
    onError: (e: any) => {
      toast({
        title: "LDAP sync failed",
        description: e?.message || "Check LDAP environment variables.",
        variant: "destructive",
      });
    },
  });

  return (
    <RoleGuard minimum="admin" fallback="page">
      <div>
        {!embedded && <SIEMNavigation title="SSO / LDAP Configuration" icon={Key} />}

        <div className="container mx-auto py-6 px-4 space-y-6">
          <div>
            <h2 className="text-2xl font-bold text-foreground">SSO / LDAP Configuration</h2>
            <p className="text-sm text-gray-500 dark:text-gray-400">
              Configure SAML single sign-on and LDAP directory sync for your deployment.
            </p>
          </div>

          {providerInfo && (
            <Card data-testid={`provider-banner-${providerParam.toLowerCase()}`} className="border-blue-300 dark:border-blue-700">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Key className="h-5 w-5" />
                  Configure {providerInfo.name}
                </CardTitle>
              </CardHeader>
              <CardContent>
                <p className="text-sm text-gray-600 dark:text-gray-300">{providerInfo.note}</p>
              </CardContent>
            </Card>
          )}

          {/* SAML Status */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Key className="h-5 w-5" />
                SAML SSO Status
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex items-center gap-3">
                {metaLoading ? (
                  <Loader2 className="h-5 w-5 animate-spin text-gray-400" />
                ) : samlEnabled ? (
                  <>
                    <CheckCircle className="h-5 w-5 text-green-500" />
                    <Badge className="bg-green-500 text-zinc-50">Enabled</Badge>
                    <span className="text-sm text-gray-600 dark:text-gray-400">
                      SAML SSO is active. SP metadata is available.
                    </span>
                  </>
                ) : (
                  <>
                    <XCircle className="h-5 w-5 text-gray-400" />
                    <Badge variant="secondary">Disabled</Badge>
                    <span className="text-sm text-gray-600 dark:text-gray-400">
                      SAML SSO is not configured. Set environment variables and restart the server.
                    </span>
                  </>
                )}
                <Button
                  variant="ghost"
                  size="icon"
                  onClick={() => refetch()}
                  title="Refresh SAML status"
                  className="ml-auto"
                >
                  <RefreshCw className="h-4 w-4" />
                </Button>
              </div>

              {samlEnabled && (
                <a href="/api/auth/saml" target="_blank" rel="noreferrer">
                  <Button variant="outline" className="gap-2">
                    <ExternalLink className="h-4 w-4" />
                    Test SSO Login
                  </Button>
                </a>
              )}

              <p className="text-xs text-gray-500 dark:text-gray-400 border-t pt-3">
                SAML configuration is read from environment variables. Changes require a server restart.
              </p>
            </CardContent>
          </Card>

          {/* SAML Environment Variables */}
          <Card>
            <CardHeader>
              <CardTitle>SAML Environment Variables</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                {ENV_VARS.map((v) => (
                  <div key={v.name} className="grid grid-cols-3 gap-4 items-center">
                    <div>
                      <code className="text-sm font-mono bg-muted px-2 py-0.5 rounded">
                        {v.name}
                      </code>
                    </div>
                    <div className="col-span-2 text-sm text-gray-600 dark:text-gray-400">
                      {v.description}
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>

          {/* SP Metadata */}
          {samlEnabled && metadataRaw && (
            <Card>
              <CardHeader>
                <CardTitle>Service Provider Metadata (XML)</CardTitle>
              </CardHeader>
              <CardContent>
                <pre className="text-xs font-mono bg-muted p-4 rounded-lg overflow-x-auto whitespace-pre-wrap break-all max-h-72 overflow-y-auto">
                  {metadataRaw}
                </pre>
                <p className="text-xs text-gray-500 dark:text-gray-400 mt-2">
                  Provide this metadata to your identity provider during IdP configuration.
                </p>
              </CardContent>
            </Card>
          )}

          {/* LDAP Sync */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Server className="h-5 w-5" />
                LDAP Directory Sync
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <p className="text-sm text-gray-600 dark:text-gray-400">
                LDAP configuration is managed through environment variables. Configure them and click
                "Sync Users" to import users from your directory.
              </p>

              <div className="space-y-3">
                {LDAP_ENV_VARS.map((v) => (
                  <div key={v.name} className="grid grid-cols-3 gap-4 items-center">
                    <div>
                      <code className="text-sm font-mono bg-muted px-2 py-0.5 rounded">
                        {v.name}
                      </code>
                    </div>
                    <div className="col-span-2 text-sm text-gray-600 dark:text-gray-400">
                      {v.description}
                    </div>
                  </div>
                ))}
              </div>

              <div className="border-t pt-4 flex items-center gap-3">
                <Button
                  onClick={() => ldapSyncMutation.mutate()}
                  disabled={ldapSyncMutation.isPending || !canSyncLdap}
                  title={canSyncLdap ? undefined : "Only a superadmin can sync users from the deployment's LDAP directory"}
                  variant="outline"
                  data-testid="button-ldap-sync"
                >
                  {ldapSyncMutation.isPending
                    ? <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                    : <Users className="h-4 w-4 mr-2" />}
                  Sync Users from LDAP
                </Button>
                <p className="text-xs text-gray-500 dark:text-gray-400">
                  LDAP config is read from environment variables. No credentials are stored in the database.
                </p>
              </div>
            </CardContent>
          </Card>
        </div>

        {/* LDAP result dialog */}
        <Dialog open={ldapDialogOpen} onOpenChange={setLdapDialogOpen}>
          <DialogContent className="max-w-lg">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <Users className="h-5 w-5" />
                LDAP Sync Results
              </DialogTitle>
            </DialogHeader>
            {ldapResult && (
              <div className="space-y-3 text-sm">
                {ldapResult.synced !== undefined && (
                  <div className="flex items-center gap-2">
                    <CheckCircle className="h-4 w-4 text-green-500" />
                    <span>Synced users: <strong>{ldapResult.synced}</strong></span>
                  </div>
                )}
                {ldapResult.message && (
                  <p className="text-gray-600 dark:text-gray-400">{ldapResult.message}</p>
                )}
                <pre className="text-xs bg-muted p-3 rounded overflow-auto max-h-48">
                  {JSON.stringify(ldapResult, null, 2)}
                </pre>
              </div>
            )}
          </DialogContent>
        </Dialog>
      </div>
    </RoleGuard>
  );
}
