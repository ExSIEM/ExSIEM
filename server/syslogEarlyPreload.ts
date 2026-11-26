/**
 * Built to dist/syslog-early.js and given to node with `--import`, by the
 * service unit, the image and `npm start`.
 *
 * node reads the server bundle's dependencies before it runs a line of the
 * bundle — 1.1 s, measured — and for that long a restart had nothing bound to
 * the UDP syslog port. This file is run first and imports only node built-ins,
 * so the port is bound some tens of milliseconds after the process starts.
 * The await matters: node finishes a preload before it reads the entry point,
 * and the bind is not done until then.
 *
 * The bundle carries the same module and takes the socket over through state
 * kept on globalThis. See server/syslogEarlyIntake.ts.
 */
import { openEarlyIntake } from "./syslogEarlyIntake";

await openEarlyIntake();
