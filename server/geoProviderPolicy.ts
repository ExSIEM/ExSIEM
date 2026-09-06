/**
 * One transport policy for the public GeoIP fallback, obeyed by every path.
 *
 * Three production paths independently decided to call `http://ip-api.com` when
 * no local MaxMind database was available: alert enrichment, reputation
 * enrichment and the legacy /api/enrich/ip route. Each carried its own copy of
 * the same reasoning — ip-api.com's free tier serves /json over plain HTTP only,
 * so the https form fails and the fallback silently dies — and only ONE of them
 * honoured the `GEOIP_PUBLIC_FALLBACK` off switch that the Build 50 work added.
 * The other two called out regardless.
 *
 * Two things follow, and this module is both of them.
 *
 * 1. THE DEFAULT IS OFF. A plaintext lookup is observable by anyone on the
 *    network path, and the answer is not merely informational: country, ISP and
 *    hosting/proxy flags feed threat scoring and analyst prioritisation, so an
 *    adversary who can rewrite the response can steer triage. Local MaxMind is
 *    the production answer; when it is absent, geo is ABSENT rather than
 *    fetched in the clear. Absent enrichment degrades a badge. Tampered
 *    enrichment degrades a decision.
 *
 * 2. ONE PLACE DECIDES. A policy that lives in three copies is a policy that
 *    holds in two of them — which is exactly what the Build 84 audit found. Any
 *    future caller asks here.
 *
 * Operators who genuinely want the public provider back set
 * `GEOIP_PUBLIC_FALLBACK=on`, and get a startup warning naming the trade-off.
 * Deployments that need network geolocation without the plaintext exposure
 * point `GEOIP_PROVIDER_URL` at a TLS-capable provider.
 */
import { createChildLogger } from "./logger";

const log = createChildLogger("geoip-policy");

/**
 * Default OFF, reversing the Build 50 default. That switch was added as an
 * escape hatch for air-gapped installs; the Build 84 audit established that the
 * safe posture is the other way round — opt IN to sending queries in the clear.
 */
const RAW = (process.env.GEOIP_PUBLIC_FALLBACK ?? "off").trim();
const ENABLED = /^(1|on|true|yes)$/i.test(RAW);

/** A TLS-capable replacement provider, if the operator configured one. */
const PROVIDER_URL = (process.env.GEOIP_PROVIDER_URL ?? "").trim();

let warned = false;

/**
 * May this process call the public GeoIP provider at all?
 * False by default — local MaxMind answers, or geo is absent.
 */
export function publicGeoFallbackEnabled(): boolean {
  if (PROVIDER_URL) return true;
  if (ENABLED && !warned) {
    warned = true;
    log.warn(
      "GEOIP_PUBLIC_FALLBACK is ON: public IP lookups leave this host over PLAINTEXT HTTP to ip-api.com. " +
      "The query is observable on the wire and the returned country/ISP/hosting fields feed threat scoring, " +
      "so a network-path adversary can influence analyst prioritisation. Prefer a synced local MaxMind " +
      "database, or set GEOIP_PROVIDER_URL to a TLS-capable provider.",
    );
  }
  return ENABLED;
}

/** True when the enabled provider is reached over plaintext (i.e. the default ip-api.com). */
export function publicGeoIsPlaintext(): boolean {
  return publicGeoFallbackEnabled() && !PROVIDER_URL.startsWith("https://");
}

/**
 * The URL to query for `ip`, or null when policy forbids the call.
 * `fields` is the provider's field selector; a configured TLS provider receives
 * the same `ip`/`fields` contract so callers stay identical across providers.
 */
export function publicGeoUrl(ip: string, fields: string): string | null {
  if (!publicGeoFallbackEnabled()) return null;
  const encoded = encodeURIComponent(ip);
  if (PROVIDER_URL) {
    const base = PROVIDER_URL.replace(/\/+$/, "");
    return `${base}/${encoded}?fields=${encodeURIComponent(fields)}`;
  }
  // ip-api.com's free tier is HTTP-only; that is why this is opt-in.
  return `http://ip-api.com/json/${encoded}?fields=${fields}`;
}
