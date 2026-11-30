import { useQuery } from "@tanstack/react-query";
import { Building2 } from "lucide-react";
import { Button } from "@/components/ui/button";

/** What GET /api/auth/sso/providers returns: a button's label and where it starts — never a credential. */
interface PublicSsoProvider {
  protocol: "saml" | "oidc";
  displayName: string;
  loginUrl: string;
  configId?: string;
}

/**
 * "Sign in with Microsoft / Google / Okta …" — one button per sign-in connector
 * this address's organisation has turned on (Sign-in & Access → SSO). The list
 * is public on purpose: it is what a login page must show before anyone has
 * signed in, and the server builds it without any secret (toPublicSsoProvider).
 *
 * A failed lookup shows nothing rather than an error: the password form and
 * passkeys still work, and SSO being unreachable is the admin's to fix.
 */
export function SsoSignInButtons() {
  const { data } = useQuery<{ providers?: PublicSsoProvider[] }>({
    queryKey: ["/api/auth/sso/providers"],
    queryFn: async () => {
      const res = await fetch("/api/auth/sso/providers", { credentials: "include" });
      return res.ok ? res.json() : { providers: [] };
    },
    retry: false,
    staleTime: 60_000,
  });
  const providers = (data?.providers ?? []).filter((p) => typeof p.loginUrl === "string" && p.loginUrl.startsWith("/"));
  if (providers.length === 0) return null;

  return (
    // Above the password form: when an organisation has connected its identity
    // provider, that is how its people are expected to sign in.
    <div className="space-y-2" data-testid="sso-sign-in">
      {providers.map((p) => (
        <Button
          key={p.configId ?? p.loginUrl}
          type="button"
          variant="outline"
          className="w-full border-sidebar-foreground/20 text-sidebar-foreground hover:bg-sidebar-foreground/10"
          // A full navigation, not a fetch: the provider's sign-in page must take over the window.
          onClick={() => { window.location.href = p.loginUrl; }}
          data-testid={`button-sso-${p.configId ?? p.protocol}`}
        >
          <Building2 className="mr-2 h-4 w-4" /> Sign in with {p.displayName}
        </Button>
      ))}
      <div className="relative py-1">
        <div className="absolute inset-0 flex items-center"><span className="w-full border-t border-sidebar-foreground/10" /></div>
        <div className="relative flex justify-center text-[11px] uppercase tracking-wide">
          <span className="bg-transparent px-2 text-sidebar-foreground/50">or use your password</span>
        </div>
      </div>
    </div>
  );
}

/** The sentence for /login?error=… after a single sign-on round trip did not end in a session. */
export function ssoErrorMessage(code: string | null): string {
  switch (code) {
    case "sso_failed":
      return "Single sign-on did not complete, so you are not signed in. Your administrator can see the reason in the audit log (a failed login) and check the connector under Sign-in & Access → SSO.";
    case "sso_session":
      return "Single sign-on succeeded but the session could not be started. Try again; if it keeps happening, ask your administrator to check the server log.";
    default:
      return "";
  }
}
