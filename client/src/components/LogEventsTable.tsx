/**
 * Search results as a table: one event a line.
 *
 * The cards showed 13–14 fields an event and about four events a screen
 * (analyst search assessment, 2.1406.0). An analyst scanning for the odd one
 * out reads a column, not a card. Each line opens the same detail the card
 * opened; nothing is on the card that is not there.
 * Layout rules: lib/logSearchLayout.ts.
 */
import { memo } from "react";
import { Archive } from "lucide-react";
import { eventRow } from "@/lib/logSearchLayout";

interface Props {
  logs: any[];
  onSelectLog: (log: any) => void;
  showRaw: boolean;
  showTenant?: boolean;
  tenantNames?: Map<string, string>;
  levelClass: (level: string | null | undefined) => string;
}

const th = "sticky top-0 z-10 bg-muted px-2 py-1.5 text-left text-[11px] font-medium uppercase tracking-wide text-muted-foreground whitespace-nowrap";
const td = "px-2 py-1 align-top whitespace-nowrap";

export const LogEventsTable = memo(function LogEventsTable({ logs, onSelectLog, showRaw, showTenant, tenantNames, levelClass }: Props) {
  return (
    <div className="overflow-x-auto rounded border" data-testid="log-events-table">
      <table className="w-full border-collapse text-xs">
        <thead>
          <tr>
            <th className={th}>Time</th>
            {showTenant && <th className={th}>Tenant</th>}
            <th className={th}>Level</th>
            <th className={th}>Category</th>
            <th className={th}>Source</th>
            <th className={th}>User</th>
            <th className={th}>Source IP</th>
            <th className={th}>Action</th>
            <th className={`${th} w-full`}>{showRaw ? "Raw line" : "Message"}</th>
          </tr>
        </thead>
        <tbody>
          {logs.map((log) => {
            const r = eventRow(log, showRaw);
            return (
              <tr
                key={log.id}
                className="cursor-pointer border-t hover:bg-muted/50 focus:bg-muted/50 focus:outline-none"
                tabIndex={0}
                role="button"
                aria-label={`Open event of ${r.time}`}
                data-testid="log-row"
                onClick={() => onSelectLog(log)}
                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onSelectLog(log); } }}
              >
                <td className={`${td} font-mono text-muted-foreground`}>{r.time}</td>
                {showTenant && <td className={`${td} text-blue-600 dark:text-blue-400`}>{log.tenantId ? (tenantNames?.get(log.tenantId) ?? log.tenantId) : ""}</td>}
                <td className={td}><span className={`rounded border px-1 py-px text-[10px] uppercase ${levelClass(r.level)}`}>{r.level || "—"}</span></td>
                <td className={td}>{r.category}</td>
                <td className={td}>{r.source}</td>
                <td className={`${td} font-mono`}>{r.user}</td>
                <td className={`${td} font-mono`}>{r.sourceIp}</td>
                <td className={`${td} font-mono`}>{r.action}</td>
                <td className="max-w-0 px-2 py-1 align-top font-mono" title={r.text}>
                  <div className="flex items-center gap-1.5">
                    {r.archived && <Archive className="h-3 w-3 shrink-0 text-muted-foreground" aria-label="Archived event" data-testid="log-row-archived" />}
                    <span className="block truncate" data-testid="log-row-text">{r.text}</span>
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
});
