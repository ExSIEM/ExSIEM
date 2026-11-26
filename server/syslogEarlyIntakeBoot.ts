/**
 * Imported for its effect, second in server/index.ts: opens the UDP syslog port
 * before the rest of the process loads. Nothing else may import this file —
 * see server/syslogEarlyIntake.ts.
 *
 * Not awaited here: the server bundle must not gain a top-level await. When
 * the process was started with `--import ./dist/syslog-early.js`
 * (server/syslogEarlyPreload.ts) the port is already open and this is a no-op.
 */
import { openEarlyIntake } from "./syslogEarlyIntake";

void openEarlyIntake();
