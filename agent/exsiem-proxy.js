/**
 * ExSIEM Endpoint Agent — outbound HTTP(S) proxy support.
 *
 * WHY THIS EXISTS. The agent connected straight to `{hostname, port}` and had no
 * proxy path at all. On any network that forces egress through a proxy — which
 * is most corporate networks — every request simply fails, and the symptom the
 * operator sees is "the agent never checks in": indistinguishable from a wrong
 * URL, a dead service, or a firewall. It is the single most likely reason a real
 * deployment cannot get off the ground.
 *
 * TWO SHAPES, because HTTP and HTTPS go through a proxy differently:
 *
 *   http   the request is sent TO the proxy with an absolute request-target
 *          ("GET http://siem/api/... HTTP/1.1"). No tunnel, nothing to upgrade.
 *   https  the proxy is asked to open a raw tunnel with CONNECT, and TLS is
 *          negotiated with the REAL server through it. The proxy sees a host and
 *          a port and nothing else — it cannot read or alter the traffic, and
 *          the agent's certificate pinning still applies end to end.
 *
 * Precedence follows the convention every other tool on the box already uses, so
 * an operator does not learn a new one: an explicit `proxyUrl` in agent-config
 * beats the environment; NO_PROXY beats both.
 *
 * Zero dependencies (http/https/net/url are built in) — the same constraint the
 * rest of the agent lives under.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const https = require("https");
const net = require("net");

// How long the CONNECT phase may take when the request carries no `timeout` of
// its own. Matches the agent's default request timeout.
const DEFAULT_CONNECT_TIMEOUT_MS = 10_000;

/**
 * Does `host` match a NO_PROXY entry?
 *
 * Honours the forms that appear in the wild: an exact host, a leading-dot or
 * bare suffix (".corp.local" and "corp.local" both match "siem.corp.local"), a
 * host:port pair, and "*" for everything. Deliberately does NOT treat a bare
 * suffix as a substring — "notcorp.local" must not match "corp.local".
 */
function noProxyMatches(noProxy, host, port) {
  const list = String(noProxy || "").split(",").map((s) => s.trim()).filter(Boolean);
  const h = String(host || "").toLowerCase();
  for (const raw of list) {
    if (raw === "*") return true;
    let entry = raw.toLowerCase();
    // host:port — the port must match too when one is given.
    const m = /^(.*):(\d+)$/.exec(entry);
    if (m) {
      if (String(port) !== m[2]) continue;
      entry = m[1];
    }
    if (entry.startsWith(".")) {
      if (h === entry.slice(1) || h.endsWith(entry)) return true;
      continue;
    }
    if (h === entry || h.endsWith(`.${entry}`)) return true;
  }
  return false;
}

/**
 * The proxy to use for `targetUrl`, or null for a direct connection.
 *
 * `cfgProxy` is the agent's own setting and wins over the environment: a service
 * started by systemd or a scheduled task often has no environment to speak of,
 * so the config file has to be able to say it on its own.
 */
function resolveProxy(targetUrl, env, cfgProxy) {
  let u;
  try { u = new URL(targetUrl); } catch { return null; }
  const e = env || {};
  const port = u.port || (u.protocol === "https:" ? "443" : "80");

  const noProxy = e.NO_PROXY || e.no_proxy || "";
  if (noProxyMatches(noProxy, u.hostname, port)) return null;

  const explicit = String(cfgProxy || "").trim();
  const fromEnv = u.protocol === "https:"
    ? (e.HTTPS_PROXY || e.https_proxy || e.ALL_PROXY || e.all_proxy || "")
    : (e.HTTP_PROXY || e.http_proxy || e.ALL_PROXY || e.all_proxy || "");
  const chosen = explicit || String(fromEnv || "").trim();
  if (!chosen) return null;

  try {
    // A bare "host:port" is what people actually type; normalise it rather than
    // failing on a form the rest of their tooling accepts.
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(chosen) ? chosen : `http://${chosen}`;
    const p = new URL(withScheme);
    if (!p.hostname) return null;
    return p;
  } catch { return null; }
}

/** Proxy-Authorization for a proxy URL carrying credentials, or null. */
function proxyAuthHeader(proxyUrl) {
  if (!proxyUrl || !proxyUrl.username) return null;
  const user = decodeURIComponent(proxyUrl.username);
  const pass = decodeURIComponent(proxyUrl.password || "");
  return `Basic ${Buffer.from(`${user}:${pass}`).toString("base64")}`;
}

/**
 * An https.Agent that reaches the target through a CONNECT tunnel.
 *
 * The TLS handshake happens over the tunnelled socket against the REAL target,
 * so server verification, a pinned CA, a pinned fingerprint and client
 * certificates all behave exactly as they do on a direct connection. The proxy
 * is a pipe, not a party.
 */
function createTunnelAgent(proxyUrl, tlsOptions) {
  const tls = require("tls");
  const auth = proxyAuthHeader(proxyUrl);
  const proxyPort = Number(proxyUrl.port) || (proxyUrl.protocol === "https:" ? 443 : 80);

  const agent = new https.Agent({ keepAlive: false });
  agent.createConnection = function (options, callback) {
    const targetHost = options.host || options.hostname;
    const targetPort = Number(options.port) || 443;
    const connectHost = `${targetHost}:${targetPort}`;

    // The hop to the proxy itself. An https:// proxy means that hop is also TLS.
    const hop = proxyUrl.protocol === "https:"
      ? tls.connect({ host: proxyUrl.hostname, port: proxyPort, servername: proxyUrl.hostname })
      : net.connect({ host: proxyUrl.hostname, port: proxyPort });

    let settled = false;
    let deadline = null;
    // True once the proxy has answered 200: from then on the wait is for the
    // target's TLS handshake, and a failure is the tunnel's, not the proxy's.
    let answered = false;
    const settle = () => {
      if (settled) return false;
      settled = true;
      if (deadline) clearTimeout(deadline);
      return true;
    };
    const fail = (err) => {
      if (!settle()) return;
      try { hop.destroy(); } catch {}
      callback(err);
    };

    // A DEADLINE ON THE CONNECT PHASE. Until the proxy answers CONNECT this
    // request has no socket, and a ClientRequest's `timeout` option is armed on
    // the socket it is eventually handed — so it covers none of this phase. A
    // proxy that accepts the TCP connection and then never answers (a wedged
    // appliance, a captive portal swallowing CONNECT, a half-open path through
    // a firewall) therefore hung every request behind it FOREVER: no error, no
    // 'timeout', so no retry, and each heartbeat, flush and action poll stalled
    // in turn with nothing in the log. The deadline covers the hop's own
    // connect (TCP, plus TLS for an https:// proxy), the wait for the CONNECT
    // status line, and the target's TLS handshake through the tunnel; the
    // request's own timeout takes over from there. It reuses
    // that timeout, so a caller that asked for 10 s gets 10 s here too.
    const connectTimeoutMs = Number(options.timeout) > 0 ? Number(options.timeout) : DEFAULT_CONNECT_TIMEOUT_MS;
    deadline = setTimeout(() => {
      const err = new Error(answered
        ? `${connectHost} did not finish the TLS handshake through proxy ${proxyUrl.hostname}:${proxyPort} within ${connectTimeoutMs} ms`
        : `proxy ${proxyUrl.hostname}:${proxyPort} did not answer CONNECT to ${connectHost} within ${connectTimeoutMs} ms`,
      );
      err.code = "ETIMEDOUT";
      fail(err);
    }, connectTimeoutMs);

    hop.once("error", (e) => { if (!answered) fail(new Error(`proxy ${proxyUrl.hostname}:${proxyPort} unreachable: ${e.message}`)); });
    // A proxy that hangs up without answering is the same failure, known sooner.
    hop.once("close", () => { if (!answered) fail(new Error(`proxy ${proxyUrl.hostname}:${proxyPort} closed the connection before answering CONNECT to ${connectHost}`)); });
    hop.once("connect", onHopReady);
    hop.once("secureConnect", onHopReady);

    let sentConnect = false;
    function onHopReady() {
      if (sentConnect) return;
      sentConnect = true;
      hop.write(
        `CONNECT ${connectHost} HTTP/1.1\r\nHost: ${connectHost}\r\n` +
        (auth ? `Proxy-Authorization: ${auth}\r\n` : "") +
        "Connection: keep-alive\r\n\r\n",
      );
    }

    let head = "";
    const onData = (chunk) => {
      head += chunk.toString("latin1");
      const end = head.indexOf("\r\n\r\n");
      if (end === -1) {
        // A proxy that answers with an unbounded body instead of a status line
        // must not be able to grow this buffer without limit.
        if (head.length > 64 * 1024) fail(new Error("proxy sent an oversized CONNECT response"));
        return;
      }
      hop.removeListener("data", onData);
      const status = /^HTTP\/1\.[01] (\d{3})/.exec(head);
      const code = status ? Number(status[1]) : 0;
      if (code !== 200) {
        // 407 is the one an operator can actually fix, so name it.
        fail(new Error(code === 407
          ? `proxy ${proxyUrl.hostname}:${proxyPort} requires authentication (407) — put credentials in the proxy URL`
          : `proxy ${proxyUrl.hostname}:${proxyPort} refused CONNECT to ${connectHost} (HTTP ${code || "?"})`));
        return;
      }
      if (settled) return;
      answered = true;
      // TLS to the REAL server, over the tunnel. Every verification option the
      // caller set is passed straight through. `host` is the name the server's
      // certificate is checked against; SNI carries it too unless it is an IP
      // address, which RFC 6066 forbids (Node warns, and its own agent sends
      // no SNI for an IP for the same reason — the identity check is unchanged).
      const secure = tls.connect({
        ...tlsOptions,
        socket: hop,
        host: targetHost,
        servername: options.servername || (net.isIP(targetHost) ? "" : targetHost),
      });
      // THE REQUEST GETS ITS SOCKET WHEN THE HANDSHAKE IS DONE, NOT BEFORE.
      // This used to hand `secure` over at once, mid-handshake. Node 22.24,
      // 24.24 and 26.15 fail a request with a bare "socket hang up" when bytes
      // from the peer are already waiting on the socket it is given (a guard
      // against response-queue poisoning; nodejs/node#68144) — and on a socket
      // that is mid-handshake the server's half of the handshake is exactly
      // that. Whether those bytes had arrived by the next tick was a race, so
      // on those versions roughly one HTTPS request in ten through a proxy
      // failed, on any proxy, with nothing in the error to say why.
      //
      // The connect deadline above keeps running until the handshake ends: a
      // server that accepts the tunnel and never finishes TLS would otherwise
      // hang the request forever, since a request with no socket has no timeout.
      const onSecure = () => {
        if (!settle()) return;
        secure.removeListener("error", onTlsError);
        secure.removeListener("close", onTlsClose);
        callback(null, secure);
      };
      const onTlsError = (e) => { if (!settle()) return; try { hop.destroy(); } catch {} callback(e); };
      const onTlsClose = () => fail(new Error(`proxy ${proxyUrl.hostname}:${proxyPort} closed the tunnel to ${connectHost} before the TLS handshake finished`));
      secure.once("secureConnect", onSecure);
      secure.once("error", onTlsError);
      secure.once("close", onTlsClose);
    };
    hop.on("data", onData);
    return undefined;
  };
  return agent;
}

/**
 * Rewrite request options to go through a proxy. Returns the options unchanged
 * when there is no proxy for this target, so callers need no branch of their own.
 *
 * `options` is what would have been passed to http(s).request for a DIRECT
 * connection; `targetUrl` is the absolute URL being requested.
 */
function applyProxy(options, targetUrl, env, cfgProxy) {
  const proxy = resolveProxy(targetUrl, env, cfgProxy);
  if (!proxy) return { options, proxied: false, proxy: null };
  // Only http:// and https:// proxies are spoken here. Anything else (socks5://,
  // a typo) used to be dialled as if it were plain HTTP — with the
  // Proxy-Authorization header — so it is refused BEFORE any credential is
  // attached (AGT-12).
  if (proxy.protocol !== "http:" && proxy.protocol !== "https:") {
    throw new Error(`proxy ${proxy.protocol}//${proxy.hostname} is not supported: use an http:// or https:// proxy URL`);
  }

  const isHttps = String(targetUrl).startsWith("https://");
  if (isHttps) {
    // Tunnelled: the request still addresses the real host, and the agent
    // carries the TLS options so pinning and client certs survive.
    const { hostname, port, path, ...rest } = options;
    void rest;
    options.agent = createTunnelAgent(proxy, {
      ca: options.ca,
      cert: options.cert,
      key: options.key,
      rejectUnauthorized: options.rejectUnauthorized,
    });
    void hostname; void port; void path;
    return { options, proxied: true, proxy };
  }

  // Plain HTTP: address the proxy, and ask for the absolute URL.
  const u = new URL(targetUrl);
  const proxyIsTls = proxy.protocol === "https:";
  options.hostname = proxy.hostname;
  options.port = Number(proxy.port) || (proxyIsTls ? 443 : 80);
  options.path = targetUrl;
  options.headers = { ...(options.headers || {}), Host: u.host };
  if (proxyIsTls) {
    // An https:// proxy is reached over TLS, whatever the target's scheme. The
    // caller still uses http.request (the TARGET is http://), which on its own
    // would send the request — and Proxy-Authorization — in cleartext to the
    // proxy's port, defaulting to 80 (AGT-12). So the connection to the proxy
    // is made here, verified against the proxy's own name.
    const tls = require("tls");
    const proxyHost = proxy.hostname;
    const proxyPort = options.port;
    delete options.agent;
    options.createConnection = () => tls.connect({
      host: proxyHost,
      port: proxyPort,
      servername: net.isIP(proxyHost) ? "" : proxyHost,
    });
  }
  const auth = proxyAuthHeader(proxy);
  if (auth) options.headers["Proxy-Authorization"] = auth;
  return { options, proxied: true, proxy };
}

/** One line for the startup banner. Credentials are never printed. */
function describeProxy(targetUrl, env, cfgProxy) {
  const p = resolveProxy(targetUrl, env, cfgProxy);
  if (!p) return "direct (no proxy)";
  const port = p.port || (p.protocol === "https:" ? 443 : 80);
  return `${p.protocol}//${p.hostname}:${port}${p.username ? " (authenticated)" : ""}`;
}

module.exports = {
  resolveProxy, applyProxy, describeProxy, noProxyMatches, proxyAuthHeader, createTunnelAgent,
  DEFAULT_CONNECT_TIMEOUT_MS,
};
