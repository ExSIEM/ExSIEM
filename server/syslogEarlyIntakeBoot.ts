/**
 * Imported for its effect, second in server/index.ts: opens the UDP syslog port
 * before the rest of the process loads. Nothing else may import this file —
 * see server/syslogEarlyIntake.ts.
 */
import { openEarlyIntake } from "./syslogEarlyIntake";

openEarlyIntake();
