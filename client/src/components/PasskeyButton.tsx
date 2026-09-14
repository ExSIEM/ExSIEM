/**
 * "Sign in with a passkey" — the login page's passwordless path.
 *
 * Shown only when this install actually has a passkey registered
 * (GET /api/auth/passkeys/support reports it), because a button that can only
 * ever fail is worse than no button on a login screen.
 *
 * The ceremony is discoverable: no e-mail is typed and none is sent. The
 * browser shows the user which of their passkeys apply to this origin, and the
 * credential they choose is what resolves the account server-side.
 */
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { startAuthentication } from "@simplewebauthn/browser";
import { Button } from "@/components/ui/button";
import { KeyRound, Loader2 } from "lucide-react";

export function PasskeyButton({ onSignedIn, onError }: { onSignedIn: () => void; onError: (m: string) => void }) {
  const [busy, setBusy] = useState(false);
  const { data: support } = useQuery<{ supported: boolean; anyRegistered?: boolean }>({
    queryKey: ["/api/auth/passkeys/support"],
    staleTime: 5 * 60_000,
    retry: false,
  });
  if (!support?.supported) return null;

  const signIn = async () => {
    setBusy(true);
    try {
      const optRes = await fetch("/api/auth/passkeys/login/options", {
        method: "POST", credentials: "include",
        headers: { "content-type": "application/json" }, body: "{}",
      });
      if (!optRes.ok) throw new Error("This server could not start a passkey sign-in.");
      const options = await optRes.json();
      // The browser (not this code) asks for the PIN or biometric and signs.
      const credential = await startAuthentication({ optionsJSON: options });
      const verifyRes = await fetch("/api/auth/passkeys/login/verify", {
        method: "POST", credentials: "include",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ credential }),
      });
      if (!verifyRes.ok) throw new Error("That passkey was not accepted.");
      onSignedIn();
    } catch (e: any) {
      // A user who dismisses the browser's prompt is not an error to shout about.
      const name = e?.name ?? "";
      if (name === "NotAllowedError" || name === "AbortError") return;
      onError(e?.message || "Passkey sign-in failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-2">
      <div className="relative py-1">
        <div className="absolute inset-0 flex items-center"><span className="w-full border-t border-sidebar-foreground/10" /></div>
        <div className="relative flex justify-center text-[11px] uppercase tracking-wide">
          <span className="bg-transparent px-2 text-sidebar-foreground/50">or</span>
        </div>
      </div>
      <Button
        type="button" variant="outline" onClick={signIn} disabled={busy}
        className="w-full border-sidebar-foreground/20 text-sidebar-foreground hover:bg-sidebar-foreground/10"
        data-testid="button-passkey-login"
      >
        {busy ? <><Loader2 className="mr-2 h-4 w-4 animate-spin" /> Waiting for your passkey…</>
              : <><KeyRound className="mr-2 h-4 w-4" /> Sign in with a passkey</>}
      </Button>
    </div>
  );
}
