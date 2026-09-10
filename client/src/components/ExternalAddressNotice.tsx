/**
 * Says, once per page that hands out a URL, which address is being handed out
 * and why it is not the one in the address bar.
 *
 * Without this the substitution would be silent, and a silent substitution is
 * its own bug report: an operator who copied `http://127.0.0.1:5000/...` into a
 * firewall yesterday needs to know today's examples changed, and one who is
 * browsing on the ExSIEM box needs to know the address shown is not what they
 * are looking at. Renders nothing when the browser's own address is already one
 * another machine can use, which is the common case.
 */
import { AlertTriangle } from "lucide-react";
import type { ExternalAddress } from "@/hooks/useExternalAddress";

export function ExternalAddressNotice({ address }: { address: ExternalAddress }) {
  if (address.problems.length === 0) return null;
  return (
    <div
      className="flex gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs"
      data-testid="notice-external-address"
    >
      <AlertTriangle className="w-4 h-4 shrink-0 text-amber-600" />
      <div className="space-y-1">
        <p className="font-medium">
          {address.differs
            ? <>These examples use <code data-testid="text-external-address">{address.origin}</code>, not the address in your browser.</>
            : <>The addresses below may not work from another machine.</>}
        </p>
        {address.problems.map((p, i) => (
          <p key={i} className="text-muted-foreground">{p}</p>
        ))}
      </div>
    </div>
  );
}
