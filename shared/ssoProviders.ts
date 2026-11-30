/**
 * Sign-in connectors: the identity providers an admin connects by NAME.
 *
 * Underneath, every connector is one of the two protocols server/ssoConfig.ts
 * already stores and runs (OIDC or SAML). What a connector adds is everything
 * the admin should not have to know: the issuer URL a provider uses, the scopes
 * it needs, the rules that make it safe, and the clicks in the provider's own
 * console. The admin pastes two or three values; the issuer, discovery and
 * scopes follow.
 *
 * Both sides read this file: the wizard (client/src/pages/sso-config.tsx)
 * builds a configuration from it, and the server enforces the same rules at
 * save time (validateSsoConfig) and at sign-in (server/ssoLogin.ts), so a
 * configuration posted straight to the API cannot skip them.
 */

export type SsoConnectorId = "microsoft" | "google" | "okta" | "oidc" | "saml";

export type SsoConnectorFieldKey =
  | "directoryId" | "oktaDomain" | "issuerUrl" | "clientId" | "clientSecret" | "entryPoint" | "idpCert";

export interface SsoConnectorField {
  key: SsoConnectorFieldKey;
  label: string;
  placeholder?: string;
  help?: string;
  secret?: boolean;
  multiline?: boolean;
}

export interface SsoConnector {
  id: SsoConnectorId;
  /** The provider as its admins know it. */
  name: string;
  /** What the login button says after "Sign in with". */
  buttonLabel: string;
  protocol: "oidc" | "saml";
  summary: string;
  consoleName: string;
  consoleUrl?: string;
  fields: SsoConnectorField[];
  /**
   * The clicks in the provider's console, in order. `{redirectUri}` and
   * `{entityId}` are replaced with this connector's values.
   */
  steps: string[];
  groups: { supported: boolean; label: string; help: string };
  /** The provider authenticates accounts from outside the organisation unless a domain is pinned. */
  requiresDomains: boolean;
  scopes: string[];
}

const OIDC_SCOPES = ["openid", "profile", "email"];

export const SSO_CONNECTORS: readonly SsoConnector[] = [
  {
    id: "microsoft",
    name: "Microsoft Entra ID",
    buttonLabel: "Microsoft",
    protocol: "oidc",
    summary: "Azure AD / Entra ID and Microsoft 365 work accounts.",
    consoleName: "Microsoft Entra admin center",
    consoleUrl: "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade",
    fields: [
      { key: "directoryId", label: "Directory (tenant) ID", placeholder: "00000000-0000-0000-0000-000000000000", help: "On the app's Overview page." },
      { key: "clientId", label: "Application (client) ID", placeholder: "00000000-0000-0000-0000-000000000000", help: "On the app's Overview page." },
      { key: "clientSecret", label: "Client secret value", secret: true, help: "The secret's Value, not its Secret ID." },
    ],
    steps: [
      "In the Microsoft Entra admin center, open App registrations and choose New registration.",
      "Name it ExSIEM, choose “Accounts in this organizational directory only”, and under Redirect URI pick Web and paste {redirectUri}",
      "From the new app's Overview page, copy the Directory (tenant) ID and the Application (client) ID.",
      "Open Certificates & secrets, add a New client secret and copy its Value.",
      "Open Token configuration, choose Add optional claim, pick ID, and tick email and xms_edov. Without xms_edov, people who already have an ExSIEM account cannot be matched to it by email.",
      "Optional, to give roles by group: Token configuration → Add groups claim → Security groups.",
    ],
    groups: {
      supported: true,
      label: "Group Object ID",
      help: "Entra sends a group's Object ID (a GUID), not its name. Find it on the group's Overview page.",
    },
    requiresDomains: false,
    scopes: OIDC_SCOPES,
  },
  {
    id: "google",
    name: "Google Workspace",
    buttonLabel: "Google",
    protocol: "oidc",
    summary: "Google Workspace accounts on your organisation's domain.",
    consoleName: "Google Cloud console",
    consoleUrl: "https://console.cloud.google.com/apis/credentials",
    fields: [
      { key: "clientId", label: "Client ID", placeholder: "1234567890-abc.apps.googleusercontent.com" },
      { key: "clientSecret", label: "Client secret", secret: true },
    ],
    steps: [
      "In the Google Cloud console, open APIs & Services → OAuth consent screen and choose Internal, so only your Workspace users can sign in.",
      "Open Credentials, choose Create credentials → OAuth client ID, and pick Web application.",
      "Under Authorized redirect URIs, add {redirectUri}",
      "Copy the Client ID and Client secret.",
    ],
    groups: {
      supported: false,
      label: "",
      help: "Google does not send groups at sign-in. New users get the default role below; change a person's role in ExSIEM afterwards.",
    },
    requiresDomains: true,
    scopes: OIDC_SCOPES,
  },
  {
    id: "okta",
    name: "Okta",
    buttonLabel: "Okta",
    protocol: "oidc",
    summary: "Okta Workforce Identity.",
    consoleName: "Okta Admin Console",
    fields: [
      { key: "oktaDomain", label: "Okta domain", placeholder: "acme.okta.com", help: "The address of your Okta org, without https://." },
      { key: "clientId", label: "Client ID", placeholder: "0oa1b2c3d4e5f6g7h8i9" },
      { key: "clientSecret", label: "Client secret", secret: true },
    ],
    steps: [
      "In the Okta Admin Console, open Applications → Create App Integration, choose OIDC – OpenID Connect, then Web Application.",
      "Set the Sign-in redirect URI to {redirectUri}",
      "Under Assignments, choose who may use ExSIEM.",
      "From the General tab, copy the Client ID and Client secret.",
      "Optional, to give roles by group: on the Sign On tab, edit OpenID Connect ID Token and set Groups claim filter to groups, Matches regex, .*",
    ],
    groups: { supported: true, label: "Okta group name", help: "The group's name exactly as Okta shows it." },
    requiresDomains: false,
    scopes: OIDC_SCOPES,
  },
  {
    id: "oidc",
    name: "Other OpenID Connect",
    buttonLabel: "SSO",
    protocol: "oidc",
    summary: "Auth0, Keycloak, OneLogin, JumpCloud, Ping, Duo and any other OIDC provider.",
    consoleName: "your identity provider",
    fields: [
      { key: "issuerUrl", label: "Issuer URL", placeholder: "https://login.example.com", help: "The address its /.well-known/openid-configuration hangs off." },
      { key: "clientId", label: "Client ID" },
      { key: "clientSecret", label: "Client secret", secret: true },
    ],
    steps: [
      "In your identity provider, create a confidential (web) OpenID Connect application.",
      "Set its redirect URI to {redirectUri}",
      "Copy its issuer URL, client ID and client secret.",
    ],
    groups: { supported: true, label: "Group name", help: "As it appears in the ID token's groups claim." },
    requiresDomains: false,
    scopes: OIDC_SCOPES,
  },
  {
    id: "saml",
    name: "SAML 2.0",
    buttonLabel: "SSO",
    protocol: "saml",
    summary: "ADFS, Ping, Duo, or any identity provider that only speaks SAML.",
    consoleName: "your identity provider",
    fields: [
      { key: "entryPoint", label: "Identity provider sign-in URL", placeholder: "https://idp.example.com/sso/saml" },
      { key: "idpCert", label: "Identity provider signing certificate", multiline: true, help: "PEM, or the bare base64 most consoles show." },
    ],
    steps: [
      "In your identity provider, create a SAML 2.0 application.",
      "Set the Assertion Consumer Service (reply) URL to {redirectUri}",
      "Set the Entity ID (audience) to {entityId}",
      "Send the user's email address as NameID or as an email attribute.",
      "Copy the sign-in URL and the signing certificate.",
    ],
    groups: { supported: true, label: "Group name", help: "As your identity provider sends it in the groups attribute." },
    requiresDomains: false,
    scopes: [],
  },
];

export function ssoConnector(id: string | null | undefined): SsoConnector | undefined {
  return SSO_CONNECTORS.find((c) => c.id === id);
}

// ── Provider rules ────────────────────────────────────────────────────────────

const MICROSOFT_LOGIN_HOST = "login.microsoftonline.com";
const GOOGLE_ISSUER = "https://accounts.google.com";
const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Entra's shared endpoints. An app pinned to one of these accepts accounts from
 * ANY Microsoft tenant (or any personal account), so "connected to Microsoft"
 * would mean "anyone with a Microsoft account can try to sign in".
 */
export const MICROSOFT_SHARED_TENANTS = ["common", "organizations", "consumers"] as const;

function hostOf(url: string | null | undefined): string {
  try { return new URL(String(url ?? "")).hostname.toLowerCase(); } catch { return ""; }
}

export function isMicrosoftIssuer(issuerUrl: string | null | undefined): boolean {
  return hostOf(issuerUrl) === MICROSOFT_LOGIN_HOST;
}

export function isGoogleIssuer(issuerUrl: string | null | undefined): boolean {
  return hostOf(issuerUrl) === "accounts.google.com";
}

/** The Entra issuer for one directory. The discovery document names the GUID form, so only that form signs in. */
export function microsoftIssuer(directoryId: string): string {
  return `https://${MICROSOFT_LOGIN_HOST}/${directoryId.trim().toLowerCase()}/v2.0`;
}

/** The directory an Entra issuer URL is pinned to, or "" if it is not an Entra v2.0 issuer. */
export function microsoftDirectoryOf(issuerUrl: string | null | undefined): string {
  if (!isMicrosoftIssuer(issuerUrl)) return "";
  const m = /^\/([^/]+)\/v2\.0\/?$/i.exec(new URL(String(issuerUrl)).pathname);
  return m ? m[1] : "";
}

/**
 * Why an Entra issuer would not work or would not be safe, or null. Shared by
 * the wizard and validateSsoConfig.
 */
export function microsoftIssuerProblem(issuerUrl: string): string | null {
  const dir = microsoftDirectoryOf(issuerUrl);
  if (!dir) {
    return `A Microsoft Entra issuer must be https://${MICROSOFT_LOGIN_HOST}/<Directory (tenant) ID>/v2.0`;
  }
  if ((MICROSOFT_SHARED_TENANTS as readonly string[]).includes(dir.toLowerCase())) {
    return `The '${dir}' endpoint accepts accounts from any Microsoft tenant. Use your own Directory (tenant) ID from the app's Overview page.`;
  }
  if (!GUID_RE.test(dir)) {
    return `Use the Directory (tenant) ID (a GUID) rather than '${dir}': Entra's discovery document names the GUID, and a domain-form issuer fails the issuer check at sign-in.`;
  }
  return null;
}

/** Okta domain → issuer (the org authorization server). Accepts it pasted with https:// or a trailing slash. */
export function oktaIssuer(domain: string): string {
  const host = domain.trim().replace(/^https?:\/\//i, "").replace(/\/.*$/, "").toLowerCase();
  return `https://${host}`;
}

/** Which connector a stored configuration came from, judged by what it points at. */
export function connectorForConfig(cfg: { protocol: string; issuerUrl?: string | null }): SsoConnectorId {
  if (cfg.protocol === "saml") return "saml";
  if (isMicrosoftIssuer(cfg.issuerUrl)) return "microsoft";
  if (isGoogleIssuer(cfg.issuerUrl)) return "google";
  if (/\.(okta|oktapreview|okta-emea)\.com$/.test(hostOf(cfg.issuerUrl))) return "okta";
  return "oidc";
}

/** The wizard's field values for a stored configuration (secrets are never sent back, so they stay blank). */
export function connectorValuesFromConfig(cfg: {
  protocol: string; issuerUrl?: string | null; clientId?: string | null; entryPoint?: string | null; idpCert?: string | null;
}): Partial<Record<SsoConnectorFieldKey, string>> {
  const id = connectorForConfig(cfg);
  const base = { clientId: cfg.clientId ?? "" };
  switch (id) {
    case "microsoft": return { ...base, directoryId: microsoftDirectoryOf(cfg.issuerUrl) };
    case "google": return base;
    case "okta": return { ...base, oktaDomain: hostOf(cfg.issuerUrl) };
    case "oidc": return { ...base, issuerUrl: cfg.issuerUrl ?? "" };
    case "saml": return { entryPoint: cfg.entryPoint ?? "", idpCert: cfg.idpCert ?? "" };
  }
}

export interface ConnectorConfigResult {
  /** The protocol-level settings to store (merged into the access settings by the caller). */
  config: {
    protocol: "oidc" | "saml";
    displayName: string;
    issuerUrl?: string;
    clientId?: string;
    clientSecret?: string;
    scopes?: string[];
    entryPoint?: string;
    idpCert?: string;
  };
  errors: string[];
}

/**
 * Turn a connector's few values into a stored configuration. `keepSecret`:
 * editing an existing connector with the secret left blank keeps the stored one.
 */
export function connectorToConfig(
  id: SsoConnectorId,
  values: Partial<Record<SsoConnectorFieldKey, string>>,
  opts: { keepSecret?: boolean } = {},
): ConnectorConfigResult {
  const c = ssoConnector(id)!;
  const v = (k: SsoConnectorFieldKey) => String(values[k] ?? "").trim();
  const errors: string[] = [];
  for (const f of c.fields) {
    if (f.key === "clientSecret" && opts.keepSecret) continue;
    if (!v(f.key)) errors.push(`${f.label} is required.`);
  }
  const oidcBase = { protocol: "oidc" as const, displayName: c.buttonLabel, clientId: v("clientId"), scopes: [...c.scopes] };
  const secret = v("clientSecret") ? { clientSecret: v("clientSecret") } : {};

  switch (id) {
    case "microsoft": {
      const dir = v("directoryId");
      if (dir) {
        const problem = microsoftIssuerProblem(microsoftIssuer(dir));
        if (problem) errors.push(problem);
      }
      if (v("clientId") && !GUID_RE.test(v("clientId"))) errors.push("The Application (client) ID is a GUID, as shown on the app's Overview page.");
      return { config: { ...oidcBase, issuerUrl: dir ? microsoftIssuer(dir) : "", ...secret }, errors };
    }
    case "google": {
      if (v("clientId") && !/\.apps\.googleusercontent\.com$/i.test(v("clientId"))) {
        errors.push("A Google client ID ends in .apps.googleusercontent.com.");
      }
      return { config: { ...oidcBase, issuerUrl: GOOGLE_ISSUER, ...secret }, errors };
    }
    case "okta": {
      const dom = v("oktaDomain");
      if (dom && !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(oktaIssuer(dom).slice("https://".length))) {
        errors.push("The Okta domain looks like acme.okta.com.");
      }
      return { config: { ...oidcBase, issuerUrl: dom ? oktaIssuer(dom) : "", ...secret }, errors };
    }
    case "oidc": {
      const iss = v("issuerUrl").replace(/\/+$/, "");
      // Only "is it a URL" here: whether plain http is allowed is the server's
      // call (validateSsoConfig refuses it unless EXSIEM_ALLOW_INSECURE_SSO_URLS
      // is set for a lab), and the wizard must not be stricter than the server.
      if (iss && !/^https?:\/\/[^/\s]+/i.test(iss)) errors.push("The issuer URL starts with https://, e.g. https://login.example.com.");
      return { config: { ...oidcBase, issuerUrl: iss, ...secret }, errors };
    }
    case "saml":
      return { config: { protocol: "saml", displayName: c.buttonLabel, entryPoint: v("entryPoint"), idpCert: v("idpCert") }, errors };
  }
}

/** Domains typed as "a.com, @b.com\nc.com" → ["a.com", "b.com", "c.com"]. */
export function parseDomainList(raw: string): string[] {
  return [...new Set(raw.split(/[\s,;]+/).map((d) => d.trim().toLowerCase().replace(/^@/, "")).filter(Boolean))];
}

// ── Sign-in rules (server/ssoLogin.ts) ────────────────────────────────────────

/**
 * Whether the provider vouches for the e-mail in this ID token.
 *
 * `email_verified` is the OIDC claim, and the login refuses to link an existing
 * account without it. Microsoft Entra never sends it. Its documented replacement
 * is the optional `xms_edov` claim ("email domain owner verified"), which says
 * the e-mail's domain is verified in the signing tenant. It counts only for an
 * Entra issuer and only when `email_verified` itself is absent. Every other
 * value is returned unchanged, so other providers behave exactly as before.
 */
export function effectiveEmailVerified(issuerUrl: string | null | undefined, claims: Record<string, unknown>): unknown {
  const ev = claims.email_verified;
  if (ev !== undefined) return ev;
  if (isMicrosoftIssuer(issuerUrl) && (claims.xms_edov === true || claims.xms_edov === "true")) return true;
  return ev;
}

/**
 * A provider-specific reason to refuse this sign-in, or null.
 *
 * Google: the e-mail domain alone does not prove a Workspace account. Anyone can
 * create a personal Google account on a work address, and it stays theirs after
 * they leave. `hd` (hosted domain) is set only for accounts the organisation's
 * Workspace manages, so a Google sign-in must carry an `hd` the configuration
 * allows. No allowed domain at all is refused too: save-time validation
 * requires one, so this only matters for a row written before that rule.
 */
export function providerSignInRefusal(
  issuerUrl: string | null | undefined,
  allowedEmailDomains: readonly string[],
  claims: Record<string, unknown>,
): string | null {
  if (isGoogleIssuer(issuerUrl)) {
    const allowed = allowedEmailDomains.map((d) => d.toLowerCase());
    if (allowed.length === 0) return "Google sign-in needs at least one allowed Workspace domain on the connector";
    const hd = typeof claims.hd === "string" ? claims.hd.toLowerCase() : "";
    if (!hd) return "This Google account is not a Workspace account of an allowed domain";
    if (!allowed.includes(hd)) return "This Google Workspace domain is not allowed for this organization's SSO";
  }
  return null;
}

/** Save-time problems for a provider, shared with validateSsoConfig. */
export function providerConfigProblems(cfg: { issuerUrl?: string | null; allowedEmailDomains?: readonly string[] | null }): string[] {
  const out: string[] = [];
  const iss = String(cfg.issuerUrl ?? "").trim();
  if (isMicrosoftIssuer(iss)) {
    const p = microsoftIssuerProblem(iss);
    if (p) out.push(p);
  }
  if (isGoogleIssuer(iss) && (cfg.allowedEmailDomains ?? []).length === 0) {
    out.push("Google sign-in needs at least one allowed Workspace domain (allowedEmailDomains). Without one, any Google account could sign in.");
  }
  return out;
}
