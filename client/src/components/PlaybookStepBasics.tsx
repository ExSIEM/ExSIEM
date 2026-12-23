/**
 * Settings for the four everyday playbook steps the visual builder had no
 * fields for: Query Logs, Create Ticket, Enrichment Lookup and Wait.
 *
 * They are the most used steps in the shipped library — 69 query, 46 ticket
 * and 35 enrichment steps across 52 playbooks — and in the builder each showed
 * a name, a timeout and nothing else. A step added there ran with empty
 * settings (a Query Logs step returned whatever was newest), and opening a
 * shipped playbook showed none of what its steps actually search for or write.
 *
 * Each field writes the key the engine reads (server/soarEngine.ts), so what
 * is typed here is what runs.
 */
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { NumberInput } from "@/components/ui/number-input";

export interface StepBasics {
  actionType: string;
  actionConfig: Record<string, unknown>;
}

/** The step types this component gives fields to. */
export const BASIC_STEP_TYPES = ["query_logs", "create_ticket", "enrichment", "wait"] as const;

const text = (v: unknown): string => (typeof v === "string" ? v : v == null ? "" : String(v));

/** `config` with `key` set, or removed when the field was cleared — an empty string is not a setting. */
export function withSetting(config: Record<string, unknown>, key: string, value: string | number | undefined): Record<string, unknown> {
  const next = { ...config };
  if (value === undefined || value === "") delete next[key];
  else next[key] = value;
  return next;
}

const PRIORITIES = ["low", "medium", "high", "critical"] as const;

export function PlaybookStepBasics<S extends StepBasics>({ step, onChange }: { step: S; onChange: (next: S) => void }) {
  const cfg = step.actionConfig ?? {};
  const set = (key: string, value: string | number | undefined) => onChange({ ...step, actionConfig: withSetting(cfg, key, value) });
  const hint = "text-[11px] text-muted-foreground";
  const label = "text-xs text-muted-foreground";

  if (step.actionType === "query_logs") {
    return (
      <div className="space-y-3" data-testid="step-basics-query-logs">
        <div className="space-y-2">
          <Label className={label}>Search for</Label>
          <Input
            data-testid="step-query"
            placeholder="e.g. sourceIp:{{triggerData.sourceIp}} AND failed"
            value={text(cfg.query)}
            onChange={(e) => set("query", e.target.value)}
            className="text-sm font-mono"
          />
          <p className={hint}>Left empty, the step searches for the triggering alert's source address.</p>
        </div>
        <div className="grid grid-cols-2 gap-2">
          <div className="space-y-2">
            <Label className={label}>Look back</Label>
            <Input
              data-testid="step-query-range"
              placeholder="e.g. 24h, 7d"
              value={text(cfg.timeRange)}
              onChange={(e) => set("timeRange", e.target.value)}
              className="text-sm"
            />
          </div>
          <div className="space-y-2">
            <Label className={label}>Rows (up to 200)</Label>
            <NumberInput
              data-testid="step-query-limit"
              min={1}
              max={200}
              value={typeof cfg.limit === "number" ? cfg.limit : 50}
              onValueChange={(v) => set("limit", v)}
              fallback={50}
              className="text-sm"
            />
          </div>
        </div>
      </div>
    );
  }

  if (step.actionType === "create_ticket") {
    const priority = text(cfg.priority ?? cfg.severity) || "medium";
    return (
      <div className="space-y-3" data-testid="step-basics-create-ticket">
        <div className="space-y-2">
          <Label className={label}>Ticket title</Label>
          <Input
            data-testid="step-ticket-title"
            placeholder="e.g. Brute force from {{triggerData.sourceIp}}"
            value={text(cfg.title)}
            onChange={(e) => set("title", e.target.value)}
            className="text-sm"
          />
        </div>
        <div className="space-y-2">
          <Label className={label}>What it should say</Label>
          <Textarea
            data-testid="step-ticket-body"
            placeholder="e.g. {{triggerData.title}} — {{triggerData.description}}"
            value={text(cfg.body ?? cfg.description)}
            onChange={(e) => set("body", e.target.value)}
            className="text-sm min-h-[72px]"
          />
        </div>
        <div className="space-y-2">
          <Label className={label}>Priority</Label>
          <div className="flex flex-wrap gap-1.5" role="radiogroup" aria-label="Ticket priority">
            {PRIORITIES.map((p) => (
              <button
                key={p}
                type="button"
                role="radio"
                aria-checked={priority === p}
                data-testid={`step-ticket-priority-${p}`}
                onClick={() => set("priority", p)}
                className={`rounded border px-2.5 py-1 text-xs capitalize transition-colors ${priority === p ? "border-blue-500 bg-blue-600 text-white" : "border-border bg-background text-muted-foreground hover:bg-muted"}`}
              >
                {p}
              </button>
            ))}
          </div>
        </div>
      </div>
    );
  }

  if (step.actionType === "enrichment") {
    return (
      <div className="space-y-2" data-testid="step-basics-enrichment">
        <Label className={label}>Look up</Label>
        <Input
          data-testid="step-enrich-ioc"
          placeholder="e.g. {{triggerData.sourceIp}}, a domain or a file hash"
          value={text(cfg.ioc)}
          onChange={(e) => set("ioc", e.target.value)}
          className="text-sm font-mono"
        />
        <p className={hint}>Left empty, the step looks up the triggering alert's source address, then its host.</p>
      </div>
    );
  }

  if (step.actionType === "wait") {
    const seconds = Number(cfg.durationSeconds ?? cfg.seconds);
    return (
      <div className="space-y-2" data-testid="step-basics-wait">
        <Label className={label}>Wait (seconds, up to 300)</Label>
        <NumberInput
          data-testid="step-wait-seconds"
          min={1}
          max={300}
          value={Number.isFinite(seconds) && seconds > 0 ? seconds : 30}
          onValueChange={(v) => set("durationSeconds", v)}
          fallback={30}
          className="text-sm"
        />
      </div>
    );
  }

  return null;
}
