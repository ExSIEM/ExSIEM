// One event must not drive N automated responses.
//
// Alert identity is per-RULE, so a single mimikatz execution writes 5 alert rows
// (measured). Offenses already stitch those into one incident, but SOAR and
// paging fanned out per alert — up to five isolate_host/block_ip runs and five
// SOC pages for one event. This pins the dedup that fixes it, including the
// escalation case: a later, MORE severe alert on the same event must still get
// through, or a critical would be silenced by a medium evaluated first.
import { _resetResponseDedup, _responseAlreadyDispatchedForTest as dedup } from "../server/realtimePipeline";

let pass = 0, fail = 0;
const check = (name: string, cond: boolean) => {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.error(`  ✗ ${name}`); }
};

_resetResponseDedup();

// Five rules matching ONE event: only the first drives a response.
const ev = "log-abc-123";
check("1st alert on an event dispatches", dedup("t1", ev, "critical") === false);
check("2nd alert on the SAME event is suppressed", dedup("t1", ev, "critical") === true);
check("3rd alert on the same event is suppressed", dedup("t1", ev, "high") === true);
check("lower-severity repeat is suppressed", dedup("t1", ev, "medium") === true);

// Escalation must survive: a critical after a medium is a NEW response.
_resetResponseDedup();
const ev2 = "log-def-456";
check("medium first dispatches", dedup("t1", ev2, "medium") === false);
check("critical after medium is NOT suppressed (escalation)", dedup("t1", ev2, "critical") === false);
check("second critical is then suppressed", dedup("t1", ev2, "critical") === true);

// Different events and tenants never interfere.
_resetResponseDedup();
check("a different event dispatches", dedup("t1", "log-1", "high") === false);
check("another distinct event dispatches", dedup("t1", "log-2", "high") === false);
check("same event id in ANOTHER tenant dispatches", dedup("t2", "log-1", "high") === false);

// No event identity → never suppress (fail open: responding twice beats never).
_resetResponseDedup();
check("null event key always dispatches (1)", dedup("t1", null, "critical") === false);
check("null event key always dispatches (2)", dedup("t1", null, "critical") === false);

console.log(`\nresponse-dedup: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
console.log("✅ One event drives one automated response");
process.exit(0);
