# Syslog restart gate failure of 2026-12-28, and what the investigation of it found

CI run 52196929406 (commit `6ebd63c`) failed one step,
`tests/a-restart-refuses-only-what-no-process-could-read.test.ts`, with
"no line sent before the stop signal is missing (565)". The next run, on
`adaa516`, passed. Neither commit touched syslog transport. An outside
investigation ("ExSIEM syslog restart investigation", 2026-12-27/28) could not
read the raw job log, did not reproduce the failure under ordinary conditions,
and reproduced two other loss paths while looking. This is the record of all
three.

## 1. The CI failure itself — what the raw log shows

The failure was in section **C, one process**, not in the two-worker section
(B passed 16 of 16, including its hand-over checks). Four checks failed:

| Check | Result |
|---|---|
| the socket bound first is the only one on the port | **failed** — a second UDP socket was on the syslog port 2.5 s after the node became ready |
| a line sent after the stream is stored | **failed** — for 300 s |
| no line sent before the stop signal is missing | **failed** — 565 |
| every missing line was sent while no process had the port | **failed** — 455 were not |

What the server's own log adds:

- The first process logged no held lines at all, at start or at stop. It read
  **none** of the 565 lines sent to it over three seconds. During its stop it
  journaled 5.
- The second process stored every line of the stream sent after the restart
  (776), and then stored nothing more: not the sentinel, sent every 10 s for
  five minutes.

Both are what a **second socket on the port** produces, appearing in each
process a few seconds after start: from that moment the first socket receives
nothing. In the first process it appeared before the stream began; in the
second, as the stream ended. It closed first during the stop, which is when the
5 lines got through.

### The mechanism, measured

Both syslog sockets were opened with `SO_REUSEADDR` and `SO_REUSEPORT`. On
Linux, a UDP socket that sets `SO_REUSEADDR` may bind a port another
`SO_REUSEADDR` socket already has, and unicast datagrams then go to the one
bound **last**. Measured on 2026-12-28: a socket with only `reuseAddr`, bound
to a port a syslog-style socket was reading, received 200 of 200 lines; the
first socket received 0. Neither side saw an error.

The NetFlow and IPFIX collectors opened their sockets with `reuseAddr`, and
they open when the rule library has loaded — the moment the second socket
appeared in both processes. The gate gives the server four ports from
`tests/_free-port.ts`, which checked only that a port was free for **TCP** and
could return the same number twice.

### What is and is not established

- Established: the mechanism (measured), that it matches all four failed checks
  and the timing in both processes, and that nothing else in the server binds a
  UDP socket at that point in start-up.
- **Not established: that this is what happened in that run.** The log does not
  print the NetFlow and IPFIX ports, so the port collision is inferred, not
  read. By my reading of how the kernel picks a free port it should be rare (on the order of one in a few thousand per
  section). No second explanation was found.

### What changed

- The syslog sockets no longer set `SO_REUSEADDR` (`server/syslogEarlyIntake.ts`,
  `server/syslogServer.ts`). They still share the port with this service's own
  sockets — a worker, the next process — through `SO_REUSEPORT`, which the
  kernel allows only between sockets of one user. Any other bind of the port
  now fails with `EADDRINUSE`.
- The flow collectors no longer set it either, and a flow port equal to the
  syslog port (or to each other) is refused at start with an error naming the
  setting (`server/lib/listenerPorts.ts`).
- `freePort()` checks UDP as well and never hands out the same port twice.
- The gate prints every socket on the port and the process holding it when the
  "only one" or the sentinel check fails, so a recurrence names its cause.

## 2. EXSIEM-SYSLOG-122-01 — early lines discarded if stopped before hand-over

The process that opens the UDP port first read datagrams into memory until a
listener took them. Stopped before that, it exited with them. Keeping the
socket across the restart did not help: those datagrams had been read off it.
Reproduced here without any injected delay by stopping a two-worker node 2.5 s
into its start: 450 lines sent before the signal, 450 missing.

Three further defects were found while fixing it:

- **A stop in the first second or two was swallowed.** The early intake
  installs a signal listener before anything else, and a signal with a listener
  no longer ends the process. Until the server installed its own stop, that
  listener only set a flag. Measured: a single-process node signalled 1.2 s into
  its start was still running 45 s later.
- **What had been sent but not yet read was dropped.** While the process loads
  its modules it does not return to the event loop, so datagrams wait in the
  socket's kernel queue. Measured: 230 lines sent in 1.2 s, 32 read by the time
  the signal was handled.
- **A worker that left part-way through the hand-over took the unsent lines
  with it.** They were logged as an error and dropped.

Now (`server/syslogEarlyIntake.ts`, `server/syslogEarlyLeftovers.ts`):

- Every early datagram is appended to a file in the turn it arrives
  (`<spool>/syslog-early/<owner>/early-….ndjson`), wherever the line journal is on.
- A listener that takes the lines must say they are in its own journal — a
  callback in one process, an acknowledgement per chunk from a worker. Until
  then the lines stay owed, in memory and in the file, and the file is rewritten
  to hold exactly what is not acknowledged.
- A worker that disconnects or exits leaves its unacknowledged lines with the
  primary for the next listener.
- The next listener to start replays any early file a previous process left,
  and deletes it only once the lines are journaled. A file that cannot be read
  is kept and tried again.
- An early stop reads the socket until a turn brings nothing new (at most
  1.5 s), then leaves — or hands the signal to the server's own stop if that
  has appeared meanwhile.

A line can be stored twice if the process is **killed** between a listener
journaling it and the early file being settled. That is the same guarantee the
line journal gives: after a kill, at least once.

Readiness now tells the two states apart: `/api/readiness` answers
`503 syslog_intake_starting` until a listener has the port and its early lines,
and `/api/health/detailed` carries the early intake's counts
(`server/lib/syslogCustody.ts`). The durable copy is what prevents the loss;
the readiness signal makes the state visible.

## 3. EXSIEM-SYSLOG-122-02 — a read error deleted the only unfinished copy

`readJournalSegment()` caught a failed read and returned an empty list, and an
empty segment is what compaction deletes. One `EIO` during compaction removed
the only copy of an unfinished item, with no error recorded. The raw replay had
the same shape.

Now (`server/ingestJournal.ts`, `server/syslogServer.ts`):

- A segment read returns its items or an error; the plain reader throws.
- Compaction and the stale retry keep a segment they could not read, or that
  came back with fewer whole items than were appended, and record why.
- The rewritten file is written and synced before the old one is removed.
- A failed write closes the segment (its line numbers no longer match its
  items); such a segment is retried whole rather than trusted.
- `flush()` says whether the write landed. The raw replay deletes the old file
  only when it did and every line was journaled.

## Gates

| Gate | What it holds |
|---|---|
| `tests/a-restart-refuses-only-what-no-process-could-read.test.ts`, section F | a built two-worker node and a single-process node stopped while starting: no line sent to the open port before the signal is missing, none stored twice, the early file gone |
| `tests/an-early-line-outlives-the-process-that-read-it.test.ts` | kill and stop before any listener; hand-over acknowledgement; a worker leaving part-way; whose leftover file may be taken; the port cannot be bound by a second socket |
| `tests/a-journal-keeps-what-it-could-not-read.test.ts` | the investigation's EIO probe, a short read, a failed write, and the replay's delete condition |

Shown to fail: section F loses 450 lines with the on-disk copy switched off;
the journal gate fails six checks with the old read-as-empty behaviour.

## 4. A held multi-line line stored once per replay

Found while chasing four gates that failed only on one database. That database
had a Log Source for 127.0.0.1 with `{"multiline": {"enabled": true,
"flushMs": 10000}}` — left by an earlier test — which is the "inherited custom
pattern" the investigation named as a possible accounting explanation.

It was more than accounting. The joiner holds a source's last line for
`flushMs` in case the event continues. The line is journaled and not done, and
the journal's retry takes any segment with an undone line older than
`SYSLOG_JOURNAL_RETRY_MS` unless a batch has it in hand. A held line was in
nobody's hand: with `flushMs` longer than the retry interval it was replayed,
held again, and stored once per replay. Measured: the last line of a 300-line
stream stored three times. Held lines now count as in hand
(`_mlHeldTok`, `server/syslogServer.ts`); `tests/a-held-multiline-line-is-not-replayed.test.ts`
fails five checks without it.

The defaults (`flushMs` 1.5 s, retry 60 s) do not meet the condition; a source
configured with a long flush did.

## The gate's accounting (the investigation's section 4)

Done in `tests/a-restart-refuses-only-what-no-process-could-read.test.ts`:

- every send has a completion callback; attempted, handed-to-the-kernel and
  send-error counts are printed;
- every sequence number in a stored row is credited — from the message and the
  raw line, every occurrence — so several lines joined into one event are not
  counted as missing;
- a line sent before the signal and missing when the count stops moving is
  given 90 s more, and how many arrived late is printed; late is not lost, and
  is not silently a pass;
- the loopback Log Source's settings are printed with each run.

- each process prints what it read off the socket as it stops
  (`[Syslog] account:` — the early intake's count and the listener's), and the
  gate adds them up and requires every datagram any process read to be stored,
  or still on disk under the spool. Measured over the four restarts of one run:
  1,335 / 1,340 / 1,063 / 1,027 read, and the same numbers stored.
- "the stream ran the whole time" is judged by its gaps (never more than a
  second apart, from before the stop until after the restart), not by a line
  count that a loaded host could miss.

## A fourth loss, found by the gate in CI the same day

CI run 52354769863 (commit d3eec49, a search-only change) failed the gate's
section F: a single-process node signalled 1.2 s into its start lost **five
lines sent 56 to 76 ms before the signal**. The account was otherwise whole —
804 datagrams read by three processes, 804 stored — so the five had never been
read by anyone.

Cause: `server/index.ts` `stopWhileStarting` called `process.exit(0)` in the
turn the signal arrived in. A starting process loads its modules without
returning to the event loop, so what was sent in that stretch is still in the
socket's queue in the kernel, and an exit discards it. The early intake's own
stop had read that queue since it was written; the server's stop, installed a
moment later in the start, did not. On the CI runner the loop had been held for
more than the 50 ms the gate allows around the signal; here it had not, which is
why the same exit lost nothing locally.

Fix: `drainEarlyIntake()` (`server/syslogEarlyIntake.ts`) — read until two 20 ms
turns bring nothing new, for at most 1.5 s, then settle the early file —
is now what both stops do before leaving. A stop that arrives during start under
a stream that never pauses takes up to 1.5 s longer.

Gate: `tests/an-early-line-outlives-the-process-that-read-it.test.ts` §7 holds
the event loop for 600 ms, sends 200 lines into it, and stops the process while
it is still held. With the drain all 200 are on disk; a stop that leaves in the
same turn keeps 32 — one read's worth. The section also requires
`stopWhileStarting` to drain before it exits.

The drain runs only in the process whose early intake still holds the socket.
The first version ran it in every process, and
`tests/the-syslog-socket-outlives-a-restart.test.ts` failed twice in two runs
(8 and 3 lines): a worker that was still starting waited 60 ms before closing
its own socket, a socket closing elsewhere re-routed the sender to it in that
time, and the lines sent 86 to 97 ms after the signal were closed with it. A
worker, and a process whose listener has taken the socket, stop at once as
before.

Not changed: the cluster primary's stop — it waits for its workers before it
exits, and reads the socket while it waits; no loss was measured there — and a
single process that is stopped after its listener took the socket but before
start-up finished, which closes that socket without a last read. The kept
socket (the service manager's descriptor store) holds what is queued across
that exit; without one, lines queued in that instant are not read.

## A fifth: a socket closed with a line it had just been handed

While the fix above was being checked, `tests/the-syslog-socket-outlives-a-restart.test.ts`
lost one line in one run of three: sent 9 ms after the stop signal, on a
two-worker node. Each worker binds a socket of its own beside the shared one,
and a stop reads it "until it is quiet, then closes it" — which cannot shut the
gap between the last read and the close. The bare mechanism (three sockets on
one port, one sender at four lines a millisecond, closing the one the sender is
hashed to) lost 8 of 16,668 lines over 12 trials.

Fix: `server/lib/udpPortGroup.ts`. A worker's own socket is connected to a
peer nobody sends from before it is closed. A connected UDP socket is no longer
chosen for other senders' datagrams (Linux 5.0 and later), what is queued on it
stays readable, and the lines go to the shared socket. The same measurement
with the connect first: 0 of 16,780 lost, none read by the detached socket
after the call. Only a socket the worker created itself is detached, and only
while the shared socket is there; the shared and the kept socket are never
connected, and one process alone does not leave the group at all (there is no
other socket to take the lines).

Gate: `tests/a-worker-leaves-the-port-group-before-it-closes.test.ts` — ten
trials on real sockets (0 lost of about 14,000; the control without the
connect loses a handful), and the rule about which socket may be detached.
Against the build: socket-outlives 44 of 44, restart 77 of 77, killed-node 31,
burst 8. One passing run of a race that showed once in three is not proof that
it is gone; the mechanism test is the evidence.
