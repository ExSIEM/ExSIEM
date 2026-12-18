/**
 * When a scheduled playbook runs — picked, not typed.
 *
 * Plain choices (every day, weekdays, one day a week, one day a month), a time
 * and a time zone, with the next three runs shown underneath so the choice can
 * be checked by reading it. A cron expression is there for anyone who wants
 * one, under "Custom". The rules are shared/playbookSchedule.ts — the same
 * ones the server applies when the playbook is saved.
 */
import { useMemo, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  DAY_NAMES, cronToSpec, specToCron, scheduleProblem, describeSchedule, nextRuns, formatInZone,
  type ScheduleKind, type ScheduleSpec,
} from "@shared/playbookSchedule";

export interface ScheduleValue { schedule: string; timezone: string }

const KINDS: { value: ScheduleKind; label: string }[] = [
  { value: "daily", label: "Every day" },
  { value: "weekdays", label: "Weekdays" },
  { value: "weekly", label: "Weekly" },
  { value: "monthly", label: "Monthly" },
  { value: "custom", label: "Custom" },
];

function zoneList(): string[] {
  try {
    const all = (Intl as any).supportedValuesOf?.("timeZone") as string[] | undefined;
    return all?.length ? ["UTC", ...all.filter((z) => z !== "UTC")] : ["UTC"];
  } catch { return ["UTC"]; }
}

/** The browser's own zone — the sensible first guess for a new schedule. */
export function browserTimeZone(): string {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"; } catch { return "UTC"; }
}

const pad = (n: number) => String(n).padStart(2, "0");

export function PlaybookScheduleEditor({ value, onChange, idPrefix }: {
  value: ScheduleValue; onChange: (v: ScheduleValue) => void; idPrefix: string;
}) {
  const read = useMemo(() => cronToSpec(value.schedule), [value.schedule]);
  // "Custom" is a way of editing, not a kind of schedule: "0 8 * * 1" typed
  // there is still Mondays at 08:00, and must not jump back to the buttons
  // mid-keystroke. An expression outside the plain choices is always custom.
  const [typing, setTyping] = useState(read.kind === "custom");
  const spec: ScheduleSpec = typing || read.kind === "custom" ? { ...read, kind: "custom" } : read;
  const zones = useMemo(zoneList, []);
  const problem = scheduleProblem(value.schedule, value.timezone);
  const runs = problem ? [] : nextRuns(value.schedule, value.timezone, 3);
  const set = (patch: Partial<ScheduleSpec>) => {
    if (patch.kind !== undefined) setTyping(patch.kind === "custom");
    // Going to "Custom" keeps the expression already chosen; coming back from
    // one the buttons cannot express starts from the time it had, or 08:00.
    if (patch.kind === "custom") return;
    const from = spec.kind === "custom" ? { ...read, kind: (patch.kind ?? "daily") as ScheduleKind } : spec;
    onChange({ ...value, schedule: specToCron({ ...from, ...patch }) });
  };

  return (
    <div className="space-y-3 rounded-md border p-3" data-testid={`${idPrefix}-schedule`}>
      <Label>Runs</Label>
      <div className="flex flex-wrap gap-2" role="group" aria-label="How often">
        {KINDS.map((k) => (
          <Button key={k.value} type="button" size="sm" variant={spec.kind === k.value ? "default" : "outline"}
            aria-pressed={spec.kind === k.value} data-testid={`${idPrefix}-schedule-kind-${k.value}`}
            onClick={() => set({ kind: k.value })}>
            {k.label}
          </Button>
        ))}
      </div>

      {spec.kind === "weekly" && (
        <div className="flex flex-wrap gap-1" role="group" aria-label="Day of the week">
          {DAY_NAMES.map((d, i) => (
            <Button key={d} type="button" size="sm" variant={spec.dayOfWeek === i ? "default" : "outline"}
              aria-pressed={spec.dayOfWeek === i} data-testid={`${idPrefix}-schedule-day-${i}`}
              onClick={() => set({ dayOfWeek: i })}>
              {d.slice(0, 3)}
            </Button>
          ))}
        </div>
      )}

      {spec.kind === "custom" ? (
        <div className="space-y-1">
          <Label htmlFor={`${idPrefix}-schedule-cron`}>Cron expression</Label>
          <Input id={`${idPrefix}-schedule-cron`} data-testid={`${idPrefix}-schedule-cron`} className="font-mono"
            placeholder="minute hour day-of-month month day-of-week" value={value.schedule}
            onChange={(e) => onChange({ ...value, schedule: e.target.value })} />
          <p className="text-xs text-muted-foreground">Five fields, for example <span className="font-mono">30 6 * * 1-5</span> for 06:30 on weekdays. No more often than every five minutes.</p>
        </div>
      ) : (
        <div className="flex flex-wrap items-end gap-3">
          {spec.kind === "monthly" && (
            <div className="space-y-1">
              <Label htmlFor={`${idPrefix}-schedule-dom`}>Day of the month</Label>
              <Input id={`${idPrefix}-schedule-dom`} data-testid={`${idPrefix}-schedule-dom`} type="number" min={1} max={28} className="w-24"
                value={spec.dayOfMonth}
                onChange={(e) => set({ dayOfMonth: Math.min(28, Math.max(1, Number(e.target.value) || 1)) })} />
            </div>
          )}
          <div className="space-y-1">
            <Label htmlFor={`${idPrefix}-schedule-time`}>At</Label>
            <Input id={`${idPrefix}-schedule-time`} data-testid={`${idPrefix}-schedule-time`} type="time" className="w-32"
              value={`${pad(spec.hour)}:${pad(spec.minute)}`}
              onChange={(e) => {
                const m = /^(\d{2}):(\d{2})/.exec(e.target.value);
                if (m) set({ hour: Number(m[1]), minute: Number(m[2]) });
              }} />
          </div>
        </div>
      )}

      <div className="space-y-1">
        <Label htmlFor={`${idPrefix}-schedule-zone`}>Time zone</Label>
        <Input id={`${idPrefix}-schedule-zone`} data-testid={`${idPrefix}-schedule-zone`} list={`${idPrefix}-schedule-zones`}
          placeholder="UTC, or a name like America/New_York" value={value.timezone}
          onChange={(e) => onChange({ ...value, timezone: e.target.value })} />
        <datalist id={`${idPrefix}-schedule-zones`}>
          {zones.map((z) => <option key={z} value={z} />)}
        </datalist>
      </div>

      {problem ? (
        <p className="text-sm text-destructive" role="alert" data-testid={`${idPrefix}-schedule-problem`}>{problem}</p>
      ) : (
        <div className="text-sm" data-testid={`${idPrefix}-schedule-summary`}>
          <p className="font-medium">{describeSchedule(value.schedule, value.timezone)}</p>
          <p className="text-xs text-muted-foreground">
            Next runs: {runs.map((r) => formatInZone(r, value.timezone)).join(" · ") || "none in the next four years"}
          </p>
        </div>
      )}
    </div>
  );
}
