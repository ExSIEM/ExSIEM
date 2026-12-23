// ExSIEM — hand-run history simulator.
//
// Backfills weeks of realistic security logs through the same HTTP ingest a log
// source uses (/api/logs/ingest, API key, historical `timestamp` per event), with
// a known set of attack incidents buried in ordinary traffic. It prints a
// manifest of what it sent — every incident's attacker address, target, time and
// event count — so a person (or a test) can then ask the product the questions
// an analyst would: is there an offense for it, and does opening it lead to
// exactly these logs?
//
// Nothing here is shipped data: it writes to whichever server you point it at,
// under a tag you can search and delete by.
//
// Usage:
//   EXSIEM_BASE=http://127.0.0.1:5000 EXSIEM_UI_EMAIL=… EXSIEM_UI_PASSWORD=… \
//     node scripts/dev/simulate-history.mjs --days 90 --events 600000 --incidents 24 --out /tmp/history.json

import fs from "node:fs";

const arg = (name, dflt) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : dflt;
};
const BASE = process.env.EXSIEM_BASE ?? "http://127.0.0.1:5000";
const EMAIL = process.env.EXSIEM_UI_EMAIL;
const PASSWORD = process.env.EXSIEM_UI_PASSWORD;
const DAYS = Number(arg("days", 90));
const EVENTS = Number(arg("events", 200000));
const INCIDENTS = Number(arg("incidents", 12));
const OUT = arg("out", "/tmp/history.json");
const TAG = arg("tag", `hist${Date.now().toString(36)}`);
const BATCH = 5000;
if (!EMAIL || !PASSWORD) { console.error("EXSIEM_UI_EMAIL and EXSIEM_UI_PASSWORD are required"); process.exit(2); }

// A small deterministic generator, so a run can be repeated exactly from its tag.
let seed = [...TAG].reduce((a, c) => (a * 31 + c.charCodeAt(0)) >>> 0, 7);
const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
const pick = (a) => a[Math.floor(rnd() * a.length)];
const int = (lo, hi) => lo + Math.floor(rnd() * (hi - lo + 1));

let cookie = "";
async function api(path, { method = "GET", body, key } = {}) {
  const headers = { origin: BASE };
  if (body !== undefined) headers["content-type"] = "application/json";
  if (cookie) headers.cookie = cookie;
  if (key) headers["x-api-key"] = key;
  const res = await fetch(`${BASE}${path}`, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  const sc = res.headers.getSetCookie?.() ?? [];
  if (sc.length) cookie = sc.map((c) => c.split(";")[0]).join("; ");
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { json = undefined; }
  return { status: res.status, json, text };
}

const login = await api("/api/auth/login", { method: "POST", body: { email: EMAIL, password: PASSWORD } });
if (login.status !== 200) { console.error("login failed", login.status, login.text.slice(0, 200)); process.exit(1); }
const keyRes = await api("/api/api-keys", { method: "POST", body: { name: `history-${TAG}`, scopes: ["write:logs"] } });
const KEY = keyRes.json?.rawKey;
if (!KEY) { console.error("could not mint an API key", keyRes.status, keyRes.text.slice(0, 200)); process.exit(1); }

const now = Date.now();
const start = now - DAYS * 86400_000;
const users = ["asmith", "bjones", "cdavis", "dlee", "eperez", "fkhan", "gwright", "hmoore", "inguyen", "jbrown", "svc-backup", "svc-deploy"];
const hosts = ["web01", "web02", "db01", "app01", "app02", "files01", "vpn01", "mail01"];
const winHosts = ["DC01", "DC02", "FS01", "WS014", "WS022", "WS037"];
const paths = ["/", "/login", "/api/orders", "/api/users/me", "/static/app.js", "/health", "/search?q=invoice", "/cart", "/checkout"];
const internal = () => `10.${int(1, 40)}.${int(0, 250)}.${int(2, 250)}`;
let serial = 0;

/** One ordinary event at `t`. Every message is unique, as real traffic is. */
function ordinary(t) {
  const n = ++serial;
  switch (n % 6) {
    case 0: {
      const u = pick(users), ip = internal();
      return { timestamp: new Date(t).toISOString(), source: "linux-auth", level: "info", category: "authentication",
        message: `sshd[${int(900, 65000)}]: Accepted publickey for ${u} from ${ip} port ${int(30000, 61000)} ssh2: ED25519 SHA256:${TAG}${n}`,
        metadata: { host: pick(hosts), sim: TAG } };
    }
    case 1: {
      const ip = internal(), st = pick([200, 200, 200, 200, 304, 404]);
      return { timestamp: new Date(t).toISOString(), source: "nginx", level: "info", category: "web",
        message: `${ip} - - "GET ${pick(paths)} HTTP/1.1" ${st} ${int(120, 90000)} "-" "Mozilla/5.0" rid=${TAG}-${n}`,
        metadata: { host: pick(["web01", "web02"]), sim: TAG } };
    }
    case 2: {
      const u = pick(users), data = { TargetUserName: u, TargetDomainName: "CORP", LogonType: "3", IpAddress: internal(), IpPort: String(int(49000, 65000)), LogonGuid: `${TAG}-${n}` };
      return { timestamp: new Date(t).toISOString(), source: "windows-eventlog", level: "info", category: "endpoint",
        message: `Security EventID 4624 (Microsoft-Windows-Security-Auditing) Information — ${Object.entries(data).map(([k, v]) => `${k}=${v}`).join(" ")}`,
        metadata: { collector: "winlog", channel: "Security", event_id: 4624, provider: "Microsoft-Windows-Security-Auditing", computer: pick(winHosts), event_data: data, sim: TAG } };
    }
    case 3:
      return { timestamp: new Date(t).toISOString(), source: "firewall", level: "info", category: "network",
        message: `action=allow src=${internal()} dst=${internal()} dport=${pick([443, 443, 80, 53, 5432, 22])} proto=tcp bytes=${int(200, 900000)} session=${TAG}${n}`,
        metadata: { host: "fw01", sim: TAG } };
    case 4:
      return { timestamp: new Date(t).toISOString(), source: "dns", level: "info", category: "network",
        message: `query[A] ${pick(["intranet", "mail", "updates", "cdn", "api", "auth"])}.corp.example from ${internal()} id=${TAG}${n}`,
        metadata: { host: "dns01", sim: TAG } };
    default: {
      const u = pick(users);
      return { timestamp: new Date(t).toISOString(), source: "linux-auth", level: "info", category: "authentication",
        message: `sudo: ${u} : TTY=pts/${int(0, 9)} ; PWD=/home/${u} ; USER=root ; COMMAND=/usr/bin/systemctl status app-${n}`,
        metadata: { host: pick(hosts), sim: TAG } };
    }
  }
}

/** The events of one incident, and the facts an analyst should be able to recover. */
function incident(i) {
  const kind = ["windows-bruteforce", "ssh-bruteforce"][i % 2];
  // Spread evenly from the oldest day to yesterday, so some land in every tier.
  const at = start + Math.floor(((i + 0.5) / INCIDENTS) * (now - 86400_000 - start));
  const attacker = `203.0.113.${(i % 250) + 1}`;
  const fails = int(24, 40);
  const events = [];
  if (kind === "windows-bruteforce") {
    const target = pick(["DC01", "DC02"]);
    for (let k = 0; k < fails; k++) {
      const data = { SubjectUserSid: "S-1-0-0", TargetUserName: `${pick(users)}`, TargetDomainName: "CORP", Status: "0xc000006d", FailureReason: "%%2313",
        SubStatus: "0xc000006a", LogonType: "3", WorkstationName: "UNKNOWN", IpAddress: attacker, IpPort: String(49000 + k), Attempt: `${TAG}-${i}-${k}` };
      events.push({ timestamp: new Date(at + k * 4000).toISOString(), source: "windows-eventlog", level: "info", category: "endpoint",
        message: `Security EventID 4625 (Microsoft-Windows-Security-Auditing) Information — ${Object.entries(data).map(([a, b]) => `${a}=${b}`).join(" ")}`,
        metadata: { collector: "winlog", channel: "Security", event_id: 4625, provider: "Microsoft-Windows-Security-Auditing", computer: target, event_data: data, sim: TAG } });
    }
    return { index: i, kind, attacker, target, at: new Date(at).toISOString(), until: new Date(at + fails * 4000).toISOString(), events };
  }
  const target = pick(["vpn01", "web01", "db01"]);
  for (let k = 0; k < fails; k++) {
    events.push({ timestamp: new Date(at + k * 3000).toISOString(), source: "linux-auth", level: "warn", category: "authentication",
      message: `sshd[${20000 + k}]: Failed password for ${pick(["root", "admin", "oracle", "postgres"])} from ${attacker} port ${40000 + k} ssh2 try=${TAG}-${i}-${k}`,
      metadata: { host: target, sim: TAG } });
  }
  events.push({ timestamp: new Date(at + fails * 3000).toISOString(), source: "linux-auth", level: "info", category: "authentication",
    message: `sshd[${20000 + fails}]: Accepted password for root from ${attacker} port ${40000 + fails} ssh2 try=${TAG}-${i}-ok`,
    metadata: { host: target, sim: TAG } });
  return { index: i, kind, attacker, target, at: new Date(at).toISOString(), until: new Date(at + (fails + 1) * 3000).toISOString(), events };
}

const incidents = Array.from({ length: INCIDENTS }, (_, i) => incident(i));
const incidentEvents = incidents.flatMap((x) => x.events).sort((a, b) => a.timestamp.localeCompare(b.timestamp));

let sent = 0, accepted = 0, rejected = 0;
const t0 = Date.now();
async function post(batch) {
  for (let attempt = 0; ; attempt++) {
    const r = await api("/api/logs/ingest", { method: "POST", key: KEY, body: batch });
    if (r.status === 200) { accepted += r.json?.accepted ?? 0; rejected += r.json?.rejected ?? 0; sent += batch.length; return; }
    if ((r.status === 429 || r.status === 503) && attempt < 30) { await new Promise((res) => setTimeout(res, 1000 + attempt * 250)); continue; }
    throw new Error(`ingest refused a batch: HTTP ${r.status} ${r.text.slice(0, 200)}`);
  }
}

// Ordinary traffic, oldest first, with the incident events merged in at their own times.
let cursor = 0;
let batch = [];
for (let n = 0; n < EVENTS; n++) {
  const t = start + Math.floor((n / EVENTS) * (now - start - 60_000));
  const iso = new Date(t).toISOString();
  while (cursor < incidentEvents.length && incidentEvents[cursor].timestamp <= iso) batch.push(incidentEvents[cursor++]);
  batch.push(ordinary(t));
  if (batch.length >= BATCH) { await post(batch); batch = []; if (sent % 50000 < BATCH) console.log(`  sent ${sent} (${Math.round(sent / ((Date.now() - t0) / 1000))}/s)`); }
}
while (cursor < incidentEvents.length) batch.push(incidentEvents[cursor++]);
if (batch.length) await post(batch);

const manifest = {
  tag: TAG, base: BASE, days: DAYS, sent, accepted, rejected, seconds: Math.round((Date.now() - t0) / 1000),
  from: new Date(start).toISOString(), to: new Date(now).toISOString(), apiKeyId: keyRes.json?.id,
  incidents: incidents.map(({ events, ...rest }) => ({ ...rest, events: events.length })),
};
fs.writeFileSync(OUT, JSON.stringify(manifest, null, 1));
console.log(JSON.stringify({ tag: TAG, sent, accepted, rejected, seconds: manifest.seconds, incidents: incidents.length, out: OUT }));
