/**
 * Passkey management for the signed-in user: list, add, remove.
 *
 * Registration happens here rather than at first login because a passkey is
 * added to an account that already exists — the ceremony is authenticated, and
 * the server binds the new credential to the caller's own id, never to one
 * named in the request.
 */
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { startRegistration } from "@simplewebauthn/browser";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { KeyRound, Loader2, Trash2, ShieldCheck, AlertTriangle } from "lucide-react";
import { useToast } from "@/hooks/use-toast";

interface Passkey {
  id: string; name: string | null; deviceType: string | null;
  backedUp: boolean; createdAt: string | null; lastUsedAt: string | null;
}

export function PasskeyManager() {
  const { toast } = useToast();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);

  const { data: support } = useQuery<{ rpId: string; rpIdSource: string; note: string }>({
    queryKey: ["/api/auth/passkeys/support"], staleTime: 5 * 60_000,
  });
  const { data: keys = [], isLoading } = useQuery<Passkey[]>({ queryKey: ["/api/auth/passkeys"] });

  const remove = useMutation({
    mutationFn: async (id: string) => {
      const r = await fetch(`/api/auth/passkeys/${id}`, { method: "DELETE", credentials: "include" });
      if (!r.ok) throw new Error("Could not remove that passkey.");
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["/api/auth/passkeys"] });
      toast({ title: "Passkey removed" });
    },
    onError: (e: any) => toast({ title: "Remove failed", description: e?.message, variant: "destructive" }),
  });

  const add = async () => {
    setBusy(true);
    try {
      const optRes = await fetch("/api/auth/passkeys/register/options", {
        method: "POST", credentials: "include",
        headers: { "content-type": "application/json" }, body: "{}",
      });
      if (!optRes.ok) throw new Error("Could not start passkey registration.");
      const options = await optRes.json();
      const credential = await startRegistration({ optionsJSON: options });
      const verifyRes = await fetch("/api/auth/passkeys/register/verify", {
        method: "POST", credentials: "include",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ credential, name: name.trim() || undefined }),
      });
      if (!verifyRes.ok) {
        const body = await verifyRes.json().catch(() => ({}));
        throw new Error(body?.error || "That passkey could not be registered.");
      }
      setName("");
      qc.invalidateQueries({ queryKey: ["/api/auth/passkeys"] });
      toast({ title: "Passkey added", description: "You can now sign in with it, without a password." });
    } catch (e: any) {
      const n = e?.name ?? "";
      if (n === "NotAllowedError" || n === "AbortError") return;  // the user dismissed the prompt
      toast({ title: "Registration failed", description: e?.message, variant: "destructive" });
    } finally { setBusy(false); }
  };

  return (
    <div className="space-y-4" data-testid="passkey-manager">
      <div>
        <h3 className="font-semibold flex items-center gap-2"><KeyRound className="h-4 w-4" /> Passkeys</h3>
        <p className="text-sm text-muted-foreground">
          A passkey signs you in with your device's PIN, fingerprint or face instead of a password.
          It cannot be phished: the browser will only use it on this site's real address, and the
          private key never leaves your device.
        </p>
      </div>

      {support?.rpIdSource === "request" && (
        <div className="flex gap-2 rounded-md border border-amber-300 dark:border-amber-800 bg-amber-50/50 dark:bg-amber-900/10 p-3 text-xs">
          <AlertTriangle className="h-4 w-4 text-amber-600 shrink-0 mt-0.5" />
          <p className="text-amber-900 dark:text-amber-200">{support.note}</p>
        </div>
      )}

      <div className="flex gap-2">
        <Input
          placeholder="Name this device (optional) — e.g. Work laptop"
          value={name} onChange={(e) => setName(e.target.value)} maxLength={100}
          data-testid="input-passkey-name"
        />
        <Button onClick={add} disabled={busy} data-testid="button-add-passkey">
          {busy ? <><Loader2 className="mr-2 h-4 w-4 animate-spin" /> Waiting…</> : "Add a passkey"}
        </Button>
      </div>

      {isLoading ? null : keys.length === 0 ? (
        <p className="text-sm text-muted-foreground">No passkeys yet.</p>
      ) : (
        <ul className="divide-y divide-border rounded-md border border-border">
          {keys.map((k) => (
            <li key={k.id} className="flex items-center justify-between gap-3 p-3" data-testid={`passkey-${k.id}`}>
              <div className="min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-medium text-sm">{k.name || "Passkey"}</span>
                  {k.backedUp && (
                    <span className="inline-flex items-center gap-1 text-[10px] uppercase tracking-wide text-green-700 dark:text-green-400 border border-green-600/40 rounded px-1">
                      <ShieldCheck className="h-3 w-3" /> synced
                    </span>
                  )}
                </div>
                <p className="text-xs text-muted-foreground">
                  Added {k.createdAt ? new Date(k.createdAt).toLocaleDateString() : "—"}
                  {k.lastUsedAt ? ` · last used ${new Date(k.lastUsedAt).toLocaleDateString()}` : " · never used"}
                  {k.backedUp ? "" : " · this device only"}
                </p>
              </div>
              <Button
                size="sm" variant="ghost" onClick={() => remove.mutate(k.id)} disabled={remove.isPending}
                title="Remove this passkey" data-testid={`button-remove-passkey-${k.id}`}
              >
                <Trash2 className="h-4 w-4" />
              </Button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
