/**
 * A search result that is not a list of events — groups from an aggregate, or
 * projected rows with no event identity — drawn as the table it is
 * (client/src/lib/resultShape.ts). No event actions: there is no event here to
 * open or to raise an offense on.
 */
import { cellText, columnLabel } from "@/lib/resultShape";
import { formatDateTime, formatNumber } from "@/lib/clock";

/** Columns that are quantities — the only ones given thousands separators. A port or an event code is not one. */
const QUANTITY = /^(?:count|sum|total|avg|mean|min|max|dc|distinct|p\d+|median|stddev)/i;

export function ResultTable({ columns, rows }: { columns: string[]; rows: readonly any[] }) {
  return (
    <div className="overflow-x-auto" data-testid="result-table">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b text-left text-muted-foreground">
            {columns.map((c) => <th key={c} className="py-2 pr-4 font-medium" data-testid={`result-col-${c}`}>{columnLabel(c)}</th>)}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} className="border-b last:border-0" data-testid={`result-row-${i}`}>
              {columns.map((c) => {
                const v = r?.[c];
                const numeric = typeof v === "number" && Number.isFinite(v) && QUANTITY.test(c);
                return (
                  <td key={c} className={`py-1.5 pr-4 font-mono text-xs break-all ${numeric ? "tabular-nums" : ""}`}>
                    {numeric ? formatNumber(v) : c === "_bucket" && v ? formatDateTime(String(v)) : cellText(v) || <span className="text-muted-foreground">—</span>}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
