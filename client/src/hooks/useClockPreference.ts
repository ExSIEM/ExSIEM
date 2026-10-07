import { useSyncExternalStore } from "react";
import {
  DEFAULT_CLOCK,
  getClockPreference,
  setClockPreference,
  subscribeClockPreference,
  type ClockPreference,
} from "@/lib/clock";

/**
 * The analyst's clock preference (local/UTC, 12h/24h), read from and written to
 * localStorage through the store in @/lib/clock. Subscribing here re-renders the
 * component when the preference changes — in this tab or another.
 *
 * The page tree subscribes once, in App's Router, so plain formatter calls in
 * any mounted page pick the change up on that render. A component wrapped in
 * React.memo, or one that memoises formatted output, is not re-rendered by its
 * parent: it calls this hook itself and passes `clock` to the formatter (or
 * lists it as a dependency) so its cells follow the preference too.
 */
export function useClockPreference(): {
  clock: ClockPreference;
  setClock: (next: Partial<ClockPreference>) => void;
} {
  const clock = useSyncExternalStore(subscribeClockPreference, getClockPreference, () => DEFAULT_CLOCK);
  return { clock, setClock: setClockPreference };
}
