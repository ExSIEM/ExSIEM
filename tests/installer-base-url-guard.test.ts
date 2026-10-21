/**
 * An installer must never bake in an address that resolves to the endpoint.
 *
 * THE DEFECT. Three routes — GET /install-agent.sh, GET /api/agents/:id/installer
 * and POST /api/agents/fleet-installer — each computed the agent's callback URL
 * inline and identically:
 *
 *   const baseUrl = (process.env.PUBLIC_BASE_URL
 *     || `${fwdProto || req.protocol}://${fwdHost || req.get("host")}`)
 *
 * PUBLIC_BASE_URL is unset on a default install, so the Host header of whoever
 * clicked Download decided it. An administrator working on the ExSIEM box is
 * browsing http://127.0.0.1:5000, so that is what went into the agent config,
 * onto a laptop across the building, and was dialled there — where 127.0.0.1 is
 * the laptop. The Windows .exe preflights and so refused to install at all;
 * every other installer succeeded and reported nothing.
 *
 * The identical defect had already been found and fixed for the mobile QR code
 * (B54-UX-006). It reached the fleet anyway because the classifier written to
 * prevent it lived in client/src, where the server could not import it. So this
 * gate pins BOTH halves: the behaviour, and the wiring that stops a fourth
 * route from growing its own copy of the question.
 *
 * Usage: npx tsx tests/installer-base-url-guard.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

import type { InstallerAddressCandidate } from "../server/lib/installerBaseUrl";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const {
  resolveInstallerBaseUrl,
  InstallerBaseUrlError,
  toBaseUrl,
  ownRoutableAddresses,
  rankOwnAddressesByRoute,
  defaultRouteAddress,
} = await import("../server/lib/installerBaseUrl");
const { generateInstaller } = await import("../server/agentInstaller");

/** A request as the routes see it: headers, protocol, and get("host"). */
function fakeReq(host: string, headers: Record<string, string> = {}, protocol = "http") {
  const lower: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = v;
  return {
    protocol,
    headers: lower,
    get: (name: string) => (name.toLowerCase() === "host" ? host : lower[name.toLowerCase()]),
  } as any;
}

const LAN: InstallerAddressCandidate[] = [
  { url: "http://192.168.1.10:5000", kind: "interface", detail: "LAN address on interface eth0" },
];
const NAMED: InstallerAddressCandidate[] = [
  { url: "http://siem.corp.local:5000", kind: "dns-name", detail: "DNS name of this host" },
  ...LAN,
];
const NOTHING: InstallerAddressCandidate[] = [];
const discover = (list: InstallerAddressCandidate[]) => async () => list;

const savedPublicBaseUrl = process.env.PUBLIC_BASE_URL;
delete process.env.PUBLIC_BASE_URL;

console.log("\n=== the address an agent is given is never the agent's own machine ===");
{
  // The exact first-run case: an administrator on the ExSIEM host, no
  // PUBLIC_BASE_URL. This is what shipped 127.0.0.1 to every endpoint.
  for (const host of ["127.0.0.1:5000", "localhost:5000", "[::1]:5000", "0.0.0.0:5000"]) {
    const r = await resolveInstallerBaseUrl(fakeReq(host), { discover: discover(LAN) });
    ok(r.url === "http://192.168.1.10:5000",
      `browsing on ${host} bakes this host's LAN address, not ${host}`);
    ok(r.reachable === true, `…and reports it as reachable from another machine (${host})`);
  }
}
{
  // The resolver takes the FIRST candidate, whatever it is — the policy about
  // which comes first lives in installerAddressCandidates and is pinned below.
  const r = await resolveInstallerBaseUrl(fakeReq("127.0.0.1:5000"), { discover: discover(NAMED) });
  ok(r.url === "http://siem.corp.local:5000", "the best candidate is what gets baked in");
  ok(r.source === "dns-name", "…and the source names what kind it was, so the page can explain the choice");
  ok(r.candidates.some((c) => c.url === "http://192.168.1.10:5000"),
    "…with the others still offered for the operator to pick");
}

console.log("\n=== the automatic choice never depends on someone else's DNS ===");
{
  // This test USED to assert the opposite: "a resolvable name beats a bare IP —
  // it survives the DHCP lease that a hard-coded address does not, and it is
  // what the endpoint's resolver uses". The first clause is true. The second
  // was an assumption this host cannot make, and it was wrong on a real
  // network: `dns.lookup` confirmed a name that existed only in this machine's
  // own resolver stack (/etc/hosts, mDNS), the boot banner advertised it, and
  // nothing else on the LAN could reach it. Same "proved it here, assumed it
  // holds there" error as the loopback address this module was written to stop.
  //
  // An IP needs no resolver at all, so it is the only candidate this host can
  // offer on its own authority. The name is still offered — and is genuinely
  // better once DNS serves it fleet-wide — but choosing it is the operator's
  // call now, made with knowledge of their network.
  const lib = readFileSync(join(ROOT, "server", "lib", "installerBaseUrl.ts"), "utf8");
  const fn = lib.slice(lib.indexOf("export async function installerAddressCandidates"));
  const addrAt = fn.indexOf("kind: \"interface\"");
  const nameAt = fn.indexOf("kind: \"dns-name\"");
  ok(addrAt > 0 && nameAt > 0, "both candidate kinds are produced");
  ok(addrAt < nameAt,
    "addresses are pushed BEFORE names, so candidates[0] — the automatic pick — never needs a resolver");

  ok(/dnsPromises\.resolve4\(name\)/.test(lib),
    "name confirmation asks real DNS servers (resolve4)");
  ok(!/dnsPromises\.lookup\(name/.test(lib),
    "…not getaddrinfo (lookup), which would accept a name only this machine can resolve");

  // And the real function, on this host, must agree.
  const { installerAddressCandidates } = await import("../server/lib/installerBaseUrl");
  const live = await installerAddressCandidates("http", "5000");
  if (live.length > 0) {
    ok(live[0].kind === "interface",
      `the live best candidate is an address, not a name (got ${live[0].kind}: ${live[0].url})`);
  } else {
    ok(true, "(this host has no routable address — nothing to order)");
  }
}
{
  // Nothing to offer is the one case where refusing beats answering: a file
  // with an unreachable address in it is worse than no file.
  let threw: any = null;
  try {
    await resolveInstallerBaseUrl(fakeReq("127.0.0.1:5000"), { discover: discover(NOTHING) });
  } catch (e) { threw = e; }
  ok(threw instanceof InstallerBaseUrlError,
    "a host with no routable address refuses to generate rather than baking loopback");
  ok(String(threw?.message).includes("127.0.0.1"),
    "…and names the address the operator is browsing, so the message is actionable");
  ok((threw?.guidance ?? []).some((g: string) => g.includes("PUBLIC_BASE_URL")),
    "…and points at the durable fix");
}

console.log("\n=== an address that already works is left alone ===");
{
  const r = await resolveInstallerBaseUrl(fakeReq("192.168.1.10:5000"), { discover: discover(LAN) });
  ok(r.url === "http://192.168.1.10:5000" && r.source === "request",
    "an administrator already browsing by LAN address keeps that address");

  const proxied = await resolveInstallerBaseUrl(
    fakeReq("127.0.0.1:5000", { "x-forwarded-host": "siem.example.com", "x-forwarded-proto": "https" }),
    { discover: discover(LAN) },
  );
  ok(proxied.url === "https://siem.example.com" && proxied.source === "request",
    "a reverse proxy's forwarded host and scheme still win over the loopback socket");
  ok(proxied.secure === true, "…and https is carried through, so agents verify certificates");
}
{
  process.env.PUBLIC_BASE_URL = "https://siem.example.com/";
  const r = await resolveInstallerBaseUrl(fakeReq("127.0.0.1:5000"), { discover: discover(LAN) });
  ok(r.url === "https://siem.example.com" && r.source === "PUBLIC_BASE_URL",
    "PUBLIC_BASE_URL wins over everything discovered, trailing slash trimmed");
  delete process.env.PUBLIC_BASE_URL;
}

console.log("\n=== the operator can still say what their network is ===");
{
  const r = await resolveInstallerBaseUrl(fakeReq("127.0.0.1:5000"), {
    override: "http://127.0.0.1:5000", discover: discover(LAN),
  });
  ok(r.url === "http://127.0.0.1:5000" && r.source === "override",
    "a TYPED loopback address is honoured — an agent on the ExSIEM host is a real deployment");
  ok(r.reachable === false && r.guidance.some((g) => g.includes("ITSELF")),
    "…and is labelled as unreachable from elsewhere rather than passed off as fine");

  let threw: any = null;
  try {
    await resolveInstallerBaseUrl(fakeReq("127.0.0.1:5000"), { override: "siem.example.com", discover: discover(LAN) });
  } catch (e) { threw = e; }
  ok(threw instanceof InstallerBaseUrlError, "an override with no scheme is refused, not silently prefixed");
}
{
  const plain = await resolveInstallerBaseUrl(fakeReq("192.168.1.10:5000"), { discover: discover(LAN) });
  ok(plain.guidance.some((g) => g.toLowerCase().includes("https")),
    "a plain-HTTP address says that agents will not verify a certificate");
}

console.log("\n=== base URL parsing rejects what the generators cannot embed ===");
{
  ok(toBaseUrl("https://siem.example.com/") === "https://siem.example.com", "a trailing slash is trimmed");
  ok(toBaseUrl("https://siem.example.com/api/x") === "https://siem.example.com", "a path is dropped, not concatenated twice");
  ok(toBaseUrl("ftp://siem.example.com") === null, "a non-http scheme is refused");
  ok(toBaseUrl("not a url") === null, "garbage is refused");
  ok(toBaseUrl("http://[fe80::1]:5000") === null,
    "a bracketed IPv6 authority is refused here, where the message can say so, not deep in the generator");
}

console.log("\n=== this host's own addresses exclude the ones that cannot leave it ===");
{
  const own = ownRoutableAddresses();
  ok(!own.some((a) => a.address.startsWith("127.")), "loopback never appears among this host's offerable addresses");
  ok(own.every((a) => a.originClass === "private-lan" || a.originClass === "public"),
    "every offered address is one another machine could route to");
}

console.log("\n=== a generated installer carries the resolved address, not the browser's ===");
{
  const r = await resolveInstallerBaseUrl(fakeReq("127.0.0.1:5000"), { discover: discover(LAN) });
  for (const os of ["linux", "macos", "windows-ps1"] as const) {
    const body = generateInstaller(os, { agentName: "endpoint-1", apiKey: "exs_test", baseUrl: r.url }, []).body.toString("utf8");
    ok(!/127\.0\.0\.1|localhost/.test(body), `the generated ${os} installer contains no loopback address`);
    ok(body.includes("192.168.1.10"), `the generated ${os} installer dials the resolved address`);
  }
}

console.log("\n=== a downloaded installer can be re-pointed without regenerating it ===");
{
  // The address is not a credential. A per-agent installer used to hard-code it
  // with no way to change it, so a file generated from the wrong address was
  // scrap and the only recourse was hand-editing agent-config.json on each
  // endpoint AFTER a failed install.
  const linux = generateInstaller("linux", { agentName: "e", apiKey: "exs_test", baseUrl: "http://192.168.1.10:5000" }, []).body.toString("utf8");
  ok(linux.includes("--url"), "the Linux installer accepts --url");
  ok(/EXSIEM_URL="\$\{EXSIEM_URL:-/.test(linux), "…and the EXSIEM_URL environment variable");
  ok(linux.includes('"tlsVerify": $TLS_VERIFY'),
    "…and derives tlsVerify from the URL in force, so --url https://… is actually verified");

  const mac = generateInstaller("macos", { agentName: "e", apiKey: "exs_test", baseUrl: "http://192.168.1.10:5000" }, []).body.toString("utf8");
  ok(mac.includes("--url") && mac.includes('"tlsVerify": $TLS_VERIFY'), "the macOS installer does the same");

  const ps1 = generateInstaller("windows-ps1", { agentName: "e", apiKey: "exs_test", baseUrl: "http://192.168.1.10:5000" }, []).body.toString("utf8");
  ok(/param\(\s*\[string\]\$Url/.test(ps1), "the PowerShell installer takes -Url");
  ok(ps1.includes("$ExsiemTlsVerify = $ExsiemUrl.ToLower().StartsWith(\"https://\")"),
    "…and derives tlsVerify from it rather than from download time");

  const sea = readFileSync(join(ROOT, "agent", "exsiem-agent-sea.js"), "utf8");
  ok(/\$\{EXE_NAME\} --url <addr>/.test(sea), "the Windows .exe documents --url");
  ok(/function buildAgentConfig\(baked, env, override\)/.test(sea),
    "…and its config builder takes the override");
  ok(/\(override && String\(override\)\.trim\(\)\) \|\| \(baked && baked\.url\)/.test(sea),
    "…with the typed address beating the baked one, which is the whole point of the flag");
}

console.log("\n=== the agent says 'wrong address', not 'connection refused' ===");
{
  const sea = readFileSync(join(ROOT, "agent", "exsiem-agent-sea.js"), "utf8");
  ok(/function loopbackHost\(rawUrl\)/.test(sea), "the installer can tell a 'this machine' address from any other");
  const pre = sea.slice(sea.indexOf("async function preflight("), sea.indexOf("async function preflight(") + 2500);
  ok(pre.includes("!health.ok && silent && loopbackHost(base)"),
    "…and applies it only when the probe FAILED with nothing answering, so an agent watching the ExSIEM host itself still installs " +
    "(and a certificate the agent refused is reported as a certificate, not as silence)");
  ok(pre.indexOf("!health.ok && loopbackHost(base)") < pre.indexOf("nothing is listening at"),
    "…before the generic network diagnosis, which would otherwise claim the port is shut");
  ok(/stage: "address"/.test(pre),
    "…reported as an ADDRESS failure, not a network one — 'nothing is listening' sends the operator after a firewall that does not exist");
  ok(pre.includes("--url"), "…and the message names the flag that fixes it on the spot");
}

console.log("\n=== no route computes this for itself any more ===");
{
  const routes = readRouteSource();

  // The wiring, per route: the block must call the resolver. Scoped to each
  // route body rather than the file, because a file-wide match would keep
  // passing while any ONE of the three regressed — this repo has already
  // shipped exactly that kind of decorative assertion.
  const routeBlocks: Array<[string, string]> = [
    ["/install-agent.sh", "app.get('/install-agent.sh'"],
    ["/api/agents/:id/installer", `app.get("/api/agents/:id/installer"`],
    ["/api/agents/fleet-installer", `app.post("/api/agents/fleet-installer"`],
    ["/api/agents/installer-capabilities", `app.get("/api/agents/installer-capabilities"`],
  ];
  for (const [label, anchor] of routeBlocks) {
    const at = routes.indexOf(anchor);
    ok(at >= 0, `${label} is still registered`);
    const block = routes.slice(at, at + 6000);
    ok(block.includes("resolveInstallerBaseUrl("),
      `${label} resolves its address through the shared resolver`);
    ok(!/PUBLIC_BASE_URL\s*\n?\s*\|\|\s*`\$\{fwdProto/.test(block),
      `${label} no longer builds an address from the Host header inline`);
  }

  // A baked address becomes root-level code execution on every endpoint that
  // runs the file, so an address must not be settable by a link an operator can
  // be sent. The unauthenticated script route takes none at all; the per-agent
  // GET takes one only behind the custom header a navigation cannot set.
  const oneLiner = routes.slice(routes.indexOf("app.get('/install-agent.sh'"), routes.indexOf("app.get('/install-agent.sh'") + 4000);
  ok(!oneLiner.includes("req.query.baseUrl"),
    "the unauthenticated one-liner takes no address from its URL — it is piped into sudo bash");
  ok(oneLiner.includes("--url"),
    "…and points at the run-time flag instead, which the operator types themselves");

  const perAgentBlock = routes.slice(routes.indexOf(`app.get("/api/agents/:id/installer"`), routes.indexOf(`app.get("/api/agents/:id/installer"`) + 6000);
  ok(/x-requested-with/i.test(perAgentBlock),
    "the per-agent route requires the UI's custom header before honouring a baseUrl override");
  ok(/override: fromOwnPage \? requestedBase : undefined/.test(perAgentBlock),
    "…and passes no override at all when it is absent, rather than trusting the query");

  // The rotate-then-fail ordering: a refused download must not have already
  // taken the deployed agent's key away ("latest installer wins").
  const perAgent = routes.slice(routes.indexOf(`app.get("/api/agents/:id/installer"`));
  const resolveAt = perAgent.indexOf("resolveInstallerBaseUrl(");
  const rotateAt = perAgent.indexOf("rotateAgentApiKey(");
  ok(resolveAt > 0 && rotateAt > resolveAt,
    "the address is resolved BEFORE the API key is rotated, so a refusal cannot lock out a live agent");
}

console.log("\n=== the classifier is shared, so it cannot be fixed in one place only ===");
{
  const shared = readFileSync(join(ROOT, "shared", "deploymentOrigin.ts"), "utf8");
  ok(shared.includes("export function classifyHost"), "the classifier lives in shared/");
  const lib = readFileSync(join(ROOT, "server", "lib", "installerBaseUrl.ts"), "utf8");
  ok(lib.includes('from "@shared/deploymentOrigin"'), "…and the server imports it rather than carrying a copy");
  const clientRe = readFileSync(join(ROOT, "client", "src", "lib", "deploymentOrigin.ts"), "utf8");
  ok(clientRe.includes('from "@shared/deploymentOrigin"') && !clientRe.includes("export function classifyHost"),
    "…and the client path re-exports it rather than being a second implementation");
}

console.log("\n=== the operator can see the address before running the file ===");
{
  const page = readFileSync(join(ROOT, "client", "src", "pages", "agents.tsx"), "utf8");
  ok(page.includes("serverAddress"), "the Agents page reads the address the server would bake in");
  ok(page.includes("text-installer-base-url"), "…and displays it in the install dialog");
  ok(page.includes("input-installer-address"), "…with a field to correct it");
  ok(/baseUrl=\$\{encodeURIComponent\(baseUrl\)\}/.test(page), "…which is sent with the download");
}

console.log("\n=== every address handed to another machine comes from the same resolver ===");
{
  // The installer was not the only surface answering "where do I reach ExSIEM?"
  // with the administrator's own browser address. Each page below prints a URL
  // for something ELSE to call — a syslog forwarder, a Fluent Bit config, a
  // webhook sender, a curl line on another host — and each built it from
  // window.location.origin, so an administrator on the ExSIEM box handed out
  // http://127.0.0.1:5000 to be pasted into a firewall.
  const surfaces: Array<[string, string]> = [
    ["log-sources", join("client", "src", "pages", "log-sources.tsx")],
    ["api-keys", join("client", "src", "pages", "api-keys.tsx")],
    ["ForwardersPanel", join("client", "src", "components", "ForwardersPanel.tsx")],
  ];
  // Comment lines are excluded on purpose: each of these files now EXPLAINS why
  // it does not use window.location.origin, and a check that could not tell an
  // explanation from a use would have to choose between failing on the comment
  // and being deleted — which is how a gate becomes decoration.
  const codeOnly = (text: string) =>
    text.split("\n").filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join("\n");
  for (const [label, rel] of surfaces) {
    const text = readFileSync(join(ROOT, rel), "utf8");
    ok(!/window\.location\.(origin|hostname)/.test(codeOnly(text)),
      `${label} no longer builds an endpoint URL from this browser's own address`);
    ok(text.includes("useExternalAddress"),
      `${label} asks what OTHER devices reach this instance at`);
    ok(text.includes("ExternalAddressNotice"),
      `${label} says so on screen, so the substitution is not silent`);
  }

  const hook = readFileSync(join(ROOT, "client", "src", "hooks", "useExternalAddress.ts"), "utf8");
  ok(hook.includes("/api/system/public-address"), "the hook reads the server's resolved address");
  ok(hook.includes("assessMobileUrl"),
    "…and decides locally whether the browser origin is usable, so nothing renders a loopback address and then corrects itself");

  const routes = readRouteSource();
  const addrAt = routes.indexOf('app.get("/api/system/public-address"');
  ok(addrAt > 0, "the server publishes that address");
  ok(routes.slice(addrAt, addrAt + 1200).includes("resolveInstallerBaseUrl("),
    "…through the same resolver the installers use, not a second implementation");
}

console.log("\n=== a link with no browser behind it is still absolute ===");
{
  // publicUrlFor is called by SCHEDULERS — a nightly report e-mail composed by a
  // timer, with no request to derive an address from. It returned the bare path
  // when PUBLIC_BASE_URL was unset, and a mail client resolves a root-relative
  // href to nothing, so every "Download report" button in every scheduled mail
  // was dead on a default install.
  const { publicUrlFor, publicUrlConfigured } = await import("../server/lib/publicUrl");
  const { refreshBestKnownPublicOrigin, bestKnownPublicOrigin, _resetInstallerAddressCache } =
    await import("../server/lib/installerBaseUrl");

  _resetInstallerAddressCache();
  await refreshBestKnownPublicOrigin("http", "5000");
  const known = bestKnownPublicOrigin();
  if (known) {
    const url = publicUrlFor("/api/reports/abc/download.pdf");
    ok(/^https?:\/\//.test(url), "a scheduled-report link is absolute without PUBLIC_BASE_URL being set");
    ok(url.startsWith(known), "…built from this host's own resolved address");
    ok(!/^https?:\/\/(127\.|localhost|0\.0\.0\.0)/.test(url), "…and never from a loopback one");
    ok(publicUrlConfigured() === true, "…so callers that ask 'is a link worth sending?' get yes");
  } else {
    ok(publicUrlFor("/api/reports/abc/download.pdf") === "/api/reports/abc/download.pdf",
      "a host with no routable address keeps the old relative-path behaviour");
  }

  process.env.PUBLIC_BASE_URL = "https://siem.example.com";
  ok(publicUrlFor("/x") === "https://siem.example.com/x", "PUBLIC_BASE_URL still wins outright");
  ok(publicUrlFor("https://elsewhere.example/x") === "https://elsewhere.example/x",
    "…and an already-absolute URL is left alone");
  delete process.env.PUBLIC_BASE_URL;

  const pub = readFileSync(join(ROOT, "server", "lib", "publicUrl.ts"), "utf8");
  ok(pub.includes("bestKnownPublicOrigin"),
    "publicUrlFor reads the resolver's answer rather than PUBLIC_BASE_URL alone");
  const boot = readFileSync(join(ROOT, "server", "index.ts"), "utf8");
  const bootReach = readFileSync(join(ROOT, "server", "lib", "bootReachability.ts"), "utf8");
  // The warm moved INTO the boot-banner decision (audit L-04): a loopback-bound
  // listener must memoize no origin at all, because the address it would
  // remember is as dead in an e-mail as it was on the banner. Boot still warms
  // it for every other bind shape — a scheduler cannot await a resolution
  // mid-e-mail — it just no longer does so unconditionally.
  ok(boot.includes("resolveBootReachability") && bootReach.includes("refreshBestKnownPublicOrigin"),
    "…and boot warms it (through the boot-reachability decision), since a scheduler cannot await a resolution mid-e-mail");
  ok(/isLoopbackHost\(opts\.bindHost\)[\s\S]{0,200}refreshBestKnownPublicOrigin/.test(bootReach),
    "…but not for a loopback bind, whose direct origin would be unreachable from anywhere an e-mail is read");
}

console.log("\n=== a config pasted into a collector is a URL, not a path ===");
{
  // `POST ${process.env.PUBLIC_BASE_URL ?? ""}/api/fluentbit/logs/<id>` collapses
  // to `POST /api/fluentbit/logs/<id>` when the variable is unset — handed to a
  // Fluent Bit instance on another machine as the address to send to.
  const routes = readRouteSource();
  const at = routes.indexOf('app.post("/api/tenants/:id/forwarder-secret"');
  ok(at > 0, "the forwarder-secret route is still registered");
  const block = routes.slice(at, at + 6000);
  ok(!/PUBLIC_BASE_URL \?\? ""/.test(block),
    "the forwarder usage lines no longer collapse to a root-relative path");
  ok(block.includes("resolveInstallerBaseUrl("),
    "…they resolve an address the collector can actually POST to");
}

console.log("\n=== the mobile page can offer an address, not just refuse one ===");
{
  // The QR guard was right to refuse a loopback origin, but refusing was all it
  // could do: the operator got an accurate explanation and an empty text box on
  // exactly the first-run setup the flow exists for.
  const mobile = readFileSync(join(ROOT, "server", "mobileRoutes.ts"), "utf8");
  ok(mobile.includes("resolveInstallerBaseUrl("), "the install-config route resolves this host's own address");
  ok(mobile.includes("resolvedOrigin"), "…and publishes it to the page");
  const page = readFileSync(join(ROOT, "client", "src", "pages", "mobile-install.tsx"), "utf8");
  ok(page.includes("config?.resolvedOrigin"), "the page prefers it when the browser origin cannot be used");
  ok(page.indexOf("config?.forwardedOrigin && assessMobileUrl") < page.indexOf("config?.resolvedOrigin && assessMobileUrl"),
    "…after a reverse proxy's own answer, which is more authoritative than an interface guess");
  ok(/assessMobileUrl\(config\.resolvedOrigin\)\.usableForQr/.test(page),
    "…and still runs it through the same guard, so a bad answer cannot become a QR code");
}

console.log("\n=== the durable setting survives an upgrade ===");
{
  // Setting PUBLIC_BASE_URL fixed nothing if the next `exsiem-update` threw it
  // away: install.sh regenerates .env from a template, and the variable was
  // named only in a warning telling the operator to re-add it by hand.
  const installer = readFileSync(join(ROOT, "install.sh"), "utf8");
  ok(/public_base_url=\$\(grep '\^PUBLIC_BASE_URL='/.test(installer),
    "install.sh reads an existing PUBLIC_BASE_URL before regenerating .env");
  ok(installer.includes("PUBLIC_BASE_URL=${public_base_url}"),
    "…and writes it back, rather than leaving the operator to remember");
  ok(installer.split("${_public_base_url_block}").length - 1 >= 3,
    "…in every deployment mode's .env, not just standalone");
  // The scheme follows the transport the installer was run with (https once a
  // certificate is configured); what must not change is that the line is a
  // COMMENT.
  ok(installer.includes("# PUBLIC_BASE_URL=${_url_scheme}://${_detected_host}") && /_url_scheme="https"/.test(installer),
    "a fresh install writes the detected address COMMENTED — a wrong static value would override the correct runtime answer");
}

console.log("\n=== the setting that makes it permanent is documented where installs happen ===");
{
  for (const doc of ["README.md", "GETTING_STARTED.md", "DEPLOYMENT.md", "docs/CONFIGURATION.md"]) {
    const text = readFileSync(join(ROOT, doc), "utf8");
    ok(text.includes("PUBLIC_BASE_URL"), `${doc} names PUBLIC_BASE_URL`);
  }
  // Every install document must connect the setting to AGENTS, not only to the
  // mobile app. That gap is the documentation half of this defect: the variable
  // was described for months as the thing that fixes a QR code, while the same
  // unset value was quietly deciding what every endpoint dials.
  for (const doc of ["README.md", "DEPLOYMENT.md", "docs/CONFIGURATION.md"]) {
    const text = readFileSync(join(ROOT, doc), "utf8");
    const tied = [...text.matchAll(/PUBLIC_BASE_URL/g)].some((m) => {
      const at = m.index ?? 0;
      return /agent/i.test(text.slice(Math.max(0, at - 500), at + 500));
    });
    ok(tied, `${doc} ties PUBLIC_BASE_URL to agents, not only to the mobile app`);
  }
}

console.log("\n=== with two NICs, the routing table decides which address the fleet is told to dial ===");
{
  // The shape that was reported: one machine on the LAN the agents live on and
  // on a second network behind its own NAT router, with no route between them.
  // The interface names are the real ones, and they are the point — the old
  // tie-break was `iface.localeCompare`, under which "enp3s0" wins over
  // "wlp3s0" for no reason other than the alphabet.
  const wired = { address: "192.168.1.133", iface: "enp3s0", originClass: "private-lan" as const, rank: 1 };
  const wifi  = { address: "192.168.12.191", iface: "wlp3s0", originClass: "private-lan" as const, rank: 1 };

  // Alphabetical order and the routing table AGREE here, so this case cannot
  // tell the two apart. It is asserted anyway: the promotion must not reorder
  // a list that was already right.
  const agreeing = rankOwnAddressesByRoute([wired, wifi], "192.168.1.133");
  ok(agreeing[0].address === "192.168.1.133", "the default-route address is offered first");
  ok(agreeing[0].viaDefaultRoute === true, "…and is marked, so the dialog can say why it was picked");

  // THE CASE THAT MATTERS. Same two networks, opposite routing — the machine
  // reaches the world through Wi-Fi. Alphabetical order still answers
  // "enp3s0", and every agent on the Wi-Fi network is then handed an address
  // nothing on their side can reach.
  const disagreeing = rankOwnAddressesByRoute([wired, wifi], "192.168.12.191");
  ok(disagreeing[0].address === "192.168.12.191",
    "when the alphabet and the routing table disagree, the routing table wins");
  ok(disagreeing.length === 2 && disagreeing[1].address === "192.168.1.133",
    "the other address is still offered, one click away, for an operator who knows better");
  ok(disagreeing.filter((a) => a.viaDefaultRoute).length === 1,
    "exactly one address is marked as the routed one");

  // DHCP having failed does not make 169.254.x a good thing to bake into a
  // fleet's config, even when it is genuinely the route out.
  const linkLocal = { address: "169.254.7.7", iface: "enp3s0", originClass: "private-lan" as const, rank: 3 };
  const withLL = rankOwnAddressesByRoute([wifi, linkLocal], "169.254.7.7");
  ok(withLL[0].address === "192.168.12.191",
    "a link-local address is not promoted even when the kernel routes through it");

  // A default route through an address this host does not offer (a tunnel whose
  // address was filtered out) must not corrupt the list.
  const unknown = rankOwnAddressesByRoute([wired, wifi], "10.8.0.6");
  ok(unknown.length === 2 && unknown[0].address === "192.168.1.133",
    "a route through an address we do not offer leaves the order untouched");

  // No default route at all — a lab bench, an air-gapped install — behaves
  // exactly as it did before this existed.
  const none = rankOwnAddressesByRoute([wired, wifi], null);
  ok(none.length === 2 && none[0] === wired && !none[0].viaDefaultRoute,
    "with no default route the ordering is unchanged and nothing is marked");
}

console.log("\n=== the routing probe answers with an address this host actually holds ===");
{
  // It sends nothing and contacts nothing; it asks the kernel which source
  // address it would choose. On a host with no route out it must say so rather
  // than inventing one, and it must never take longer than its timeout — this
  // sits in front of an installer download.
  const started = Date.now();
  const addr = await defaultRouteAddress(1000);
  const took = Date.now() - started;
  ok(took < 3000, `the probe returned in ${took}ms, well inside a download's patience`);
  ok(addr === null || /^\d+\.\d+\.\d+\.\d+$/.test(addr), "it answers with an IPv4 address or with null");
  if (addr) {
    const own = ownRoutableAddresses();
    // Deliberately NOT asserted as "this address is offerable": a container or
    // a VPN can genuinely route out through an address ownRoutableAddresses
    // filters, and an assertion that fails on a correct machine gets deleted.
    // What IS asserted is that the probe reports a real interface address —
    // never loopback, which would be the old defect in a new place.
    console.log(`  (routes out via ${addr}; offerable: ${own.map((a) => a.address).join(", ") || "none"})`);
    ok(!addr.startsWith("127.") && addr !== "0.0.0.0",
      "the routing probe never reports loopback or the unspecified address");
  } else {
    ok(true, "no default route here — the ranking falls back, which is the documented behaviour");
  }
}

console.log("\n=== behind nginx, the port handed out is the PROXY's, never the app's ===");
{
  // The exact shape a standalone --tls-self-signed install produces, and the
  // shape the installer recommends: nginx terminates TLS on 443, the app binds
  // 127.0.0.1:5000, and PORT=5000 is in the environment because that is where
  // the app listens. Reported from a live install's Reachability panel:
  //
  //   Endpoints are told to reach this instance at https://192.168.1.133:5000.
  //   Nothing answered at https://192.168.1.133:5000/api/health → ECONNREFUSED.
  const savedPort = process.env.PORT;
  process.env.PORT = "5000";
  delete process.env.PUBLIC_BASE_URL;
  try {
    // `discover` here REFLECTS its arguments instead of returning a canned
    // string. The shared helper ignores proto/port, so it would have reported
    // the same URL no matter what the resolver computed — it could not have
    // seen this defect, which is why it did not.
    const reflecting = async (proto: string, port: string) => [{
      url: `${proto}://192.168.1.133${port ? `:${port}` : ""}`,
      kind: "interface" as const,
      detail: "LAN address on interface enp4s0",
    }];

    // Browsing on the box, through nginx: Host has no port, X-Forwarded-Proto says https.
    const viaProxy = fakeReq("127.0.0.1", { "x-forwarded-proto": "https" });
    const r = await resolveInstallerBaseUrl(viaProxy, { discover: reflecting });

    // THE ASSERTION THAT MATTERS. :5000 is where the app listens; nothing on
    // the network can reach it on a standalone install, by design.
    ok(!/:5000/.test(r.url), `the advertised address carries no :5000 (got ${r.url})`);
    ok(r.url.startsWith("https://"), "…and keeps the proxy's scheme");

    // A Host WITH a port still means that port — the direct plain-HTTP install.
    const direct = fakeReq("192.168.1.10:5000");
    const d = await resolveInstallerBaseUrl(direct, { discover: discover(LAN) });
    ok(/:5000$/.test(d.url), `a Host that names a port keeps it (got ${d.url})`);

    // X-Forwarded-Port wins when the proxy sets it, which is the explicit signal.
    const fwd = fakeReq("127.0.0.1", { "x-forwarded-proto": "https", "x-forwarded-port": "8443" });
    const f = await resolveInstallerBaseUrl(fwd, { discover: reflecting });
    ok(/:8443/.test(f.url), `X-Forwarded-Port is honoured (got ${f.url})`);

    // And a non-loopback Host without a port is taken as-is, default port implied.
    const named = fakeReq("siem.example.com", { "x-forwarded-proto": "https" });
    const n = await resolveInstallerBaseUrl(named, { discover: discover(LAN) });
    ok(n.url === "https://siem.example.com", `a named host keeps its default port (got ${n.url})`);
  } finally {
    if (savedPort === undefined) delete process.env.PORT; else process.env.PORT = savedPort;
  }
}

if (savedPublicBaseUrl === undefined) delete process.env.PUBLIC_BASE_URL;
else process.env.PUBLIC_BASE_URL = savedPublicBaseUrl;

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of failures) console.log(`  - ${f}`);
  process.exit(1);
}
