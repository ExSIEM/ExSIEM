/**
 * "What will this thing do to my server, and what does it send you?"
 *
 * Those are the two questions every operator asks before putting an endpoint
 * agent on a production host, and until now the Agents page could answer
 * neither. It offered a download and a config dialog full of `enableWhodata`
 * checkboxes, with no statement of what any of it watched or what left the
 * machine. This component answers both, per OS, from the shared capability
 * table that is cross-checked against the shipped agent/ modules — so it cannot
 * drift into marketing.
 *
 * Capabilities the selected OS cannot run are shown as explicitly UNAVAILABLE
 * rather than hidden. Silently dropping them would make the matrix look
 * complete on every platform and quietly mislead: an operator comparing Windows
 * and Linux needs to see that who-data attribution is Linux-only, not merely
 * fail to notice it.
 *
 * #StumpIndustriesLLC;)
 */
import { Badge } from "@/components/ui/badge";
import {
  AGENT_CAPABILITIES,
  CAPABILITY_GROUPS,
  capabilitiesForOs,
  capabilitiesUnavailableOn,
  defaultOnCountForOs,
  type AgentOs,
  type CapabilityGroup,
} from "@shared/agentCapabilities";
import {
  Radar, Eye, FileCheck2, Zap, Settings, Send, Minus, type LucideIcon,
} from "lucide-react";

const GROUP_ICON: Record<CapabilityGroup, LucideIcon> = {
  Detection: Radar,
  Visibility: Eye,
  Integrity: FileCheck2,
  Response: Zap,
  Operations: Settings,
};

/** One line per group so the matrix reads as prose, not a checkbox dump. */
const GROUP_BLURB: Record<CapabilityGroup, string> = {
  Detection: "Decides on the host itself, so an alert exists even when the network doesn't.",
  Visibility: "The raw telemetry an investigation needs later, whether or not anything fired.",
  Integrity: "Notices when the things that should never change, change.",
  Response: "Acts on the endpoint — only ever on an instruction issued by the server.",
  Operations: "How the agent takes care of itself and the data it holds.",
};

function CapabilityRow({
  label, what, sends, defaultOn, unavailable,
}: {
  label: string; what: string; sends: string; defaultOn: boolean; unavailable?: boolean;
}) {
  return (
    <div
      className={`rounded-lg border p-3 space-y-1.5 transition-colors ${
        unavailable ? "opacity-55 bg-muted/30" : "hover:border-primary/40 hover:bg-muted/30"
      }`}
      data-testid={`capability-row${unavailable ? "-unavailable" : ""}`}
    >
      <div className="flex items-start justify-between gap-2">
        <span className="text-sm font-medium leading-tight">{label}</span>
        {unavailable ? (
          <Badge variant="outline" className="shrink-0 text-[10px]">
            <Minus className="w-3 h-3 mr-1" />Not on this OS
          </Badge>
        ) : defaultOn ? (
          <Badge variant="secondary" className="shrink-0 text-[10px]">On by default</Badge>
        ) : (
          <Badge variant="outline" className="shrink-0 text-[10px]">Opt-in</Badge>
        )}
      </div>
      <p className="text-xs text-muted-foreground leading-snug">{what}</p>
      <p className="text-xs leading-snug flex items-start gap-1.5 text-muted-foreground">
        <Send className="w-3 h-3 mt-0.5 shrink-0 opacity-70" />
        <span><span className="font-medium text-foreground/80">Sends back:</span> {sends}</span>
      </p>
    </div>
  );
}

export function AgentCapabilityMatrix({ os }: { os: AgentOs }) {
  const available = capabilitiesForOs(os);
  const unavailable = capabilitiesUnavailableOn(os);
  const defaultOn = defaultOnCountForOs(os);

  return (
    <div className="space-y-4" data-testid="agent-capability-matrix">
      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
        <Badge variant="secondary" data-testid="capability-count">
          {available.length} of {AGENT_CAPABILITIES.length} capabilities on this OS
        </Badge>
        <Badge variant="outline">{defaultOn} enabled out of the box</Badge>
        <Badge variant="outline">{available.length - defaultOn} opt-in</Badge>
      </div>

      {CAPABILITY_GROUPS.map((group) => {
        const rows = available.filter((c) => c.group === group);
        if (rows.length === 0) return null;
        const Icon = GROUP_ICON[group];
        return (
          <div key={group} className="space-y-2">
            <div className="flex items-center gap-2">
              <Icon className="w-4 h-4 text-primary shrink-0" />
              <h4 className="text-sm font-semibold">{group}</h4>
              <span className="text-xs text-muted-foreground hidden sm:inline">{GROUP_BLURB[group]}</span>
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              {rows.map((c) => (
                <CapabilityRow
                  key={c.id}
                  label={c.label}
                  what={c.what}
                  sends={c.sends}
                  defaultOn={c.defaultOn}
                />
              ))}
            </div>
          </div>
        );
      })}

      {unavailable.length > 0 && (
        <div className="space-y-2 pt-1">
          <div className="flex items-center gap-2">
            <Minus className="w-4 h-4 text-muted-foreground shrink-0" />
            <h4 className="text-sm font-semibold text-muted-foreground">Not available on this platform</h4>
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            {unavailable.map((c) => (
              <CapabilityRow
                key={c.id}
                label={c.label}
                what={c.what}
                sends={c.sends}
                defaultOn={c.defaultOn}
                unavailable
              />
            ))}
          </div>
        </div>
      )}

      <p className="text-xs text-muted-foreground border-t pt-3">
        Nothing here ships file contents, packet payloads, or a screen. Every line above states exactly
        what leaves the host; anything marked opt-in stays off until you turn it on in Configure.
      </p>
    </div>
  );
}

export default AgentCapabilityMatrix;
