/**
 * In-session MFA step-up.
 *
 * The server answers `403 { mfaStepUpRequired: true }` for a session that has
 * not yet proven a second factor in a tenant that requires one — typically a
 * SAML/OIDC login whose identity provider asserted a password-only context.
 * queryClient.ts routes that answer here with `?next=` naming the page the
 * user was on; a valid authenticator code (or a backup code) marks the session
 * verified and the user is returned to that page.
 *
 * It is a page under /mfa-setup rather than a modal because the whole app
 * shell is gated: every data query the shell makes answers the same 403 until
 * the step-up is done, and a modal over a shell of empty panels is a worse
 * place to type a code than one card. The path shares the /mfa-setup root on
 * purpose — the deception engine reserves SPA roots by first segment so a
 * honeypot can never shadow a console route, and a new root would need a new
 * reservation.
 */
import { useMemo, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Loader2, KeyRound, Lock } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { apiJson, queryClient, clearSelectedTenant } from "@/lib/queryClient";

export const MFA_STEP_UP_PATH = "/mfa-setup/step-up";

/**
 * The page to return to after the step-up: a same-origin path only. A `next`
 * that names another origin (`//evil`, `https://…`, a backslash trick) would
 * turn this page into an open redirect off the back of a successful MFA, so
 * anything that is not a plain in-app path falls back to the home page. The
 * step-up page itself is never a valid destination (it would loop).
 */
export function safeReturnPath(raw: string | null | undefined): string {
  const s = (raw ?? "").trim();
  if (!s.startsWith("/") || s.startsWith("//") || s.startsWith("/\\") || /[\r\n]/.test(s)) return "/";
  if (s === MFA_STEP_UP_PATH || s.startsWith(MFA_STEP_UP_PATH + "?")) return "/";
  return s;
}

export default function MfaStepUp() {
  const next = useMemo(() => safeReturnPath(new URLSearchParams(window.location.search).get("next")), []);
  const [code, setCode] = useState("");
  const [errorMsg, setErrorMsg] = useState("");

  const verify = useMutation({
    mutationFn: async (c: string) => apiJson<{ success: boolean; backupCodeUsed?: boolean }>("/api/auth/mfa-step-up", "POST", { code: c }),
    onSuccess: () => {
      setErrorMsg("");
      // The session's assurance changed, so nothing cached under the gated
      // session is trustworthy: drop it all and load the destination fresh.
      queryClient.clear();
      window.location.assign(next);
    },
    onError: (err: any) => setErrorMsg(err?.message ?? "Verification failed"),
  });

  const signOut = useMutation({
    mutationFn: async () => apiJson("/api/auth/logout", "POST"),
    onSettled: () => { clearSelectedTenant(); queryClient.clear(); window.location.assign("/"); },
  });

  return (
    <div className="flex min-h-[70vh] items-center justify-center p-4" data-testid="mfa-step-up">
      <Card className="w-full max-w-md shadow-lg">
        <CardHeader className="text-center pb-2">
          <div className="mx-auto mb-4 w-16 h-16 bg-amber-600/20 rounded-full flex items-center justify-center">
            <Lock className="h-8 w-8 text-amber-500" />
          </div>
          <CardTitle className="text-2xl font-bold">Verify it&apos;s you</CardTitle>
          <CardDescription>
            Your organization requires two-factor authentication. Enter the 6-digit code from your
            authenticator app, or one of your backup codes, to continue.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4 pt-4">
          {errorMsg && (
            <Alert variant="destructive" data-testid="mfa-step-up-error">
              <AlertDescription>{errorMsg}</AlertDescription>
            </Alert>
          )}
          <form
            onSubmit={(e) => { e.preventDefault(); if (code.trim()) verify.mutate(code); }}
            className="space-y-4"
          >
            <div className="space-y-1">
              <Label htmlFor="step-up-code">Verification Code</Label>
              <Input
                id="step-up-code"
                type="text"
                placeholder="000000"
                inputMode="numeric"
                maxLength={20}
                autoComplete="one-time-code"
                autoFocus
                className="text-center text-xl tracking-[0.5em]"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                data-testid="input-mfa-step-up-code"
              />
            </div>
            <Button type="submit" className="w-full" disabled={verify.isPending || !code.trim()} data-testid="button-mfa-step-up-verify">
              {verify.isPending ? (
                <><Loader2 className="mr-2 h-4 w-4 animate-spin" /> Verifying...</>
              ) : (
                <><KeyRound className="mr-2 h-4 w-4" /> Verify Code</>
              )}
            </Button>
            <Button
              type="button"
              variant="ghost"
              className="w-full text-muted-foreground"
              disabled={signOut.isPending}
              onClick={() => signOut.mutate()}
              data-testid="button-mfa-step-up-signout"
            >
              Sign out instead
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
