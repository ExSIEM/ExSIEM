/**
 * The window a billing period names.
 *
 * The Billing dashboard's period selector (Current Period, Last Month, This
 * Quarter, This Year) changed nothing but the CSV filename: /api/billing/usage
 * was fixed at the last 30 days whatever was selected. The route now takes
 * ?period= and this helper says what each period covers, so the page and the
 * gate agree on the window:
 *
 *   current  — the last 30 days (what the route always answered)
 *   last     — the previous calendar month, in UTC
 *   quarter  — this calendar quarter to date, UTC
 *   year     — this calendar year to date, UTC
 *
 * `until` is exclusive and null when the window runs to now.
 */
export type BillingPeriod = "current" | "last" | "quarter" | "year";
export const BILLING_PERIODS: readonly BillingPeriod[] = ["current", "last", "quarter", "year"];

export interface BillingWindow {
  period: BillingPeriod;
  since: Date;
  until: Date | null;
  label: string;
}

export function billingPeriodWindow(raw: unknown, now: Date = new Date()): BillingWindow {
  const period = (BILLING_PERIODS as readonly string[]).includes(String(raw ?? "")) ? (raw as BillingPeriod) : "current";
  const y = now.getUTCFullYear(), m = now.getUTCMonth();
  switch (period) {
    case "last":
      return { period, since: new Date(Date.UTC(y, m - 1, 1)), until: new Date(Date.UTC(y, m, 1)), label: "Last month" };
    case "quarter":
      return { period, since: new Date(Date.UTC(y, Math.floor(m / 3) * 3, 1)), until: null, label: "This quarter to date" };
    case "year":
      return { period, since: new Date(Date.UTC(y, 0, 1)), until: null, label: "This year to date" };
    default:
      return { period: "current", since: new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000), until: null, label: "Last 30 days" };
  }
}

/** Whether an instant falls inside the window ([since, until)). */
export function inBillingWindow(w: BillingWindow, at: Date): boolean {
  return at.getTime() >= w.since.getTime() && (w.until === null || at.getTime() < w.until.getTime());
}
