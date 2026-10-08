/**
 * The SLA chip on an offense row, from the deadline the SERVER set.
 *
 * WHAT WAS WRONG. soc-command-center.tsx carried its own SLA table — critical
 * 8h, high 24h, medium 72h, low 168h, counted from createdAt — while the
 * offense page hard-coded 8/24/72h and cases read the tenant's policy. Three
 * clocks for one incident, and the Command Center's was invented in the
 * browser: an offense whose tenant policy said 4h showed "6.2h left".
 *
 * WHAT IT IS NOW. The chip reads `slaDeadline` (an ISO string the offense
 * list route computes from the tenant policy) and shows NOTHING when there is
 * none — a missing deadline is a fact the analyst should see as absence, not
 * as a number nobody set. Pure, so it can be tested without a page.
 *
 * #StumpIndustriesLLC;)
 */

export interface SlaChip { label: string; color: string }

/** Hours remaining until `slaDeadline` (negative = breached), or null when there is no usable deadline. */
export function slaHoursRemaining(slaDeadline: string | null | undefined, now: number = Date.now()): number | null {
  if (!slaDeadline) return null;
  const deadlineMs = new Date(slaDeadline).getTime();
  if (!Number.isFinite(deadlineMs)) return null;
  return (deadlineMs - now) / 3_600_000;
}

/** The chip for a remaining-hours value; null when there is no deadline to show. */
export function formatSla(hours: number | null): SlaChip | null {
  if (hours === null || !Number.isFinite(hours)) return null;
  if (hours < 0)  return { label: `BREACHED ${Math.abs(hours).toFixed(1)}h`, color: "text-red-500" };
  if (hours < 2)  return { label: `${(hours * 60).toFixed(0)}m left`, color: "text-red-400" };
  if (hours < 8)  return { label: `${hours.toFixed(1)}h left`, color: "text-orange-400" };
  return { label: `${hours.toFixed(0)}h left`, color: "text-green-400" };
}

/** One call for a row: the chip from the server's deadline, or null. */
export function slaChipFor(slaDeadline: string | null | undefined, now: number = Date.now()): SlaChip | null {
  return formatSla(slaHoursRemaining(slaDeadline, now));
}
