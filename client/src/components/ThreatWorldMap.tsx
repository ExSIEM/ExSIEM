import { useEffect, useRef, useState, useCallback } from "react";
import {
  ComposableMap,
  Geographies,
  Geography,
  Marker,
  ZoomableGroup,
  type Geography as GeoFeature,
} from "react-simple-maps";
import { motion, AnimatePresence } from "framer-motion";

// ─── Types ────────────────────────────────────────────────────────────────────

export interface ThreatEvent {
  id: string;
  /** null when the source IP could not be geolocated — never a guessed position. */
  lat: number | null;
  lng: number | null;
  /** false when the server had no geolocation for this source. */
  located?: boolean;
  country: string;
  severity: "critical" | "high" | "medium" | "low";
  count: number;
  source: string;
}

interface TooltipState {
  visible: boolean;
  x: number;
  y: number;
  country: string;
  count: number;
  severity: string;
}

interface AggregatedMarker {
  key: string;
  lat: number;
  lng: number;
  country: string;
  count: number;
  severity: "critical" | "high" | "medium" | "low";
  sources: string[];
}

// ─── Constants ────────────────────────────────────────────────────────────────

// World-countries TopoJSON for the threat map.
//
// Resolution order:
//   1. /world-atlas-countries-110m.json — local copy in client/public/.
//      Air-gapped installs should bundle this file (download once from
//      jsdelivr below and drop it next to favicon.png).
//   2. https://cdn.jsdelivr.net/... — public CDN fallback. Works in
//      browsers with internet access; fails silently in air-gapped
//      environments without crashing the page.
//
// react-simple-maps Geographies accepts a URL OR a TopoJSON object.
// We let it use the URL string directly; on fetch failure it just
// renders nothing instead of the markers crashing the whole component,
// which is acceptable graceful degradation (the threat dots still
// render over the ocean background).
const GEO_URL = "/world-atlas-countries-110m.json";

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#22c55e",
};

const SEVERITY_ORDER: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

const MAP_COLORS = {
  background: "#0a0f1e",
  ocean: "#0d1525",
  land: "#1a2744",
  borders: "#2a3a5c",
};

// ─── Pulse Dot ────────────────────────────────────────────────────────────────

interface PulseDotProps {
  severity: "critical" | "high" | "medium" | "low";
  size?: number;
}

function PulseDot({ severity, size = 8 }: PulseDotProps) {
  const color = SEVERITY_COLORS[severity] ?? SEVERITY_COLORS.low;
  return (
    <g>
      <circle r={size} fill={color} opacity={0.9} />
      <motion.circle
        r={size}
        fill="none"
        stroke={color}
        strokeWidth={1.5}
        initial={{ r: size, opacity: 0.8 }}
        animate={{ r: size * 3, opacity: 0 }}
        transition={{ duration: 1.5, repeat: Infinity, ease: "easeOut" }}
      />
    </g>
  );
}

// ─── Aggregate helpers ────────────────────────────────────────────────────────

function aggregateEvents(events: ThreatEvent[]): AggregatedMarker[] {
  const map = new Map<string, AggregatedMarker>();

  for (const evt of events) {
    // Events the server could not geolocate now arrive with lat/lng null instead
    // of an invented position (the API used to scatter them randomly across the
    // US, which drew real threats at fake places). A marker needs real
    // coordinates, so skip them here rather than plot them somewhere wrong.
    if (evt.lat == null || evt.lng == null || Number.isNaN(evt.lat) || Number.isNaN(evt.lng)) continue;
    const key = evt.country || `${evt.lat.toFixed(1)},${evt.lng.toFixed(1)}`;
    const existing = map.get(key);
    if (existing) {
      existing.count += evt.count;
      if (!existing.sources.includes(evt.source)) {
        existing.sources.push(evt.source);
      }
      if (SEVERITY_ORDER[evt.severity] > SEVERITY_ORDER[existing.severity]) {
        existing.severity = evt.severity;
      }
    } else {
      map.set(key, {
        key,
        lat: evt.lat,
        lng: evt.lng,
        country: evt.country || "Unknown",
        count: evt.count,
        severity: evt.severity,
        sources: [evt.source],
      });
    }
  }

  return Array.from(map.values()).sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
  );
}

function dotSize(count: number): number {
  if (count >= 100) return 12;
  if (count >= 50) return 10;
  if (count >= 20) return 8;
  if (count >= 5) return 6;
  return 5;
}

// ─── Main Component ───────────────────────────────────────────────────────────

interface ThreatWorldMapProps {
  /** External events; if omitted the component manages its own SSE stream */
  events?: ThreatEvent[];
  /** Height of the map container (default 480px) */
  height?: number;
  /** Compact mode for dashboard widgets */
  compact?: boolean;
}

export function ThreatWorldMap({
  events: externalEvents,
  height = 480,
  compact = false,
}: ThreatWorldMapProps) {
  const [internalEvents, setInternalEvents] = useState<ThreatEvent[]>([]);
  const [tooltip, setTooltip] = useState<TooltipState>({
    visible: false,
    x: 0,
    y: 0,
    country: "",
    count: 0,
    severity: "",
  });
  const [sseStatus, setSseStatus] = useState<"connecting" | "connected" | "error" | "idle">(
    externalEvents ? "idle" : "connecting"
  );

  // Geography data — try local copy first (air-gapped friendly), fall back
  // to CDN. When both fail we render markers over the ocean background with
  // no country shapes; not pretty but not broken.
  const [geography, setGeography] = useState<string | object>(GEO_URL);
  useEffect(() => {
    let cancelled = false;
    (async () => {
      const localUrl  = "/world-atlas-countries-110m.json";
      const cdnUrl    = "https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json";

      // Local copy first. Static-asset routes fall through to the SPA
      // index.html on miss (200 HTML), so checking content-type rather than
      // status is what actually distinguishes "asset exists" from "missing".
      // Skip the CDN fallback when the local asset is missing — the CDN is
      // almost always blocked in production deployments anyway, and the
      // resulting cert/403 just adds console noise without a working map.
      try {
        const localRes = await fetch(localUrl, { cache: "force-cache" });
        const ct = localRes.headers.get("content-type") ?? "";
        if (localRes.ok && /json/i.test(ct)) {
          const json = await localRes.json();
          if (!cancelled) setGeography(json);
          return;
        }
        // Local missing — render markers over plain ocean, skip CDN.
        return;
      } catch {
        // Network error reaching the same-origin asset is extremely unusual
        // (means the page itself wouldn't have loaded). Fall through to CDN
        // as a last-resort retry.
      }
      // Runtime CDN fallback is OPT-IN only (SOC audit F-08): strict-egress /
      // air-gapped deployments must never reach an external CDN at runtime. It is
      // disabled unless the operator sets VITE_ALLOW_MAP_CDN=true at build time;
      // otherwise we render markers over a plain ocean rather than phoning home.
      if (import.meta.env.VITE_ALLOW_MAP_CDN === "true") {
        try {
          const cdnRes = await fetch(cdnUrl, { cache: "force-cache" });
          if (cdnRes.ok) {
            const json = await cdnRes.json();
            if (!cancelled) setGeography(json);
            return;
          }
        } catch { /* no map data available — render markers over plain ocean */ }
      }
    })();
    return () => { cancelled = true; };
  }, []);

  const esRef = useRef<EventSource | null>(null);
  const retryRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const retryDelay = useRef(1000);

  const events = externalEvents ?? internalEvents;

  // ─── SSE connection ─────────────────────────────────────────────────────────

  const connect = useCallback(() => {
    if (externalEvents) return; // managed externally
    if (esRef.current) {
      esRef.current.close();
    }

    setSseStatus("connecting");
    const es = new EventSource("/api/stream/threat-map");
    esRef.current = es;

    es.onopen = () => {
      setSseStatus("connected");
      retryDelay.current = 1000;
    };

    es.onmessage = (e: MessageEvent) => {
      try {
        const data: ThreatEvent[] = JSON.parse(e.data as string);
        if (Array.isArray(data)) {
          setInternalEvents(data);
        }
      } catch {
        // ignore malformed frames
      }
    };

    es.onerror = () => {
      setSseStatus("error");
      es.close();
      esRef.current = null;
      // Exponential backoff capped at 30 s
      const delay = Math.min(retryDelay.current, 30000);
      retryDelay.current = Math.min(delay * 2, 30000);
      retryRef.current = setTimeout(() => connect(), delay);
    };
  }, [externalEvents]);

  useEffect(() => {
    if (!externalEvents) {
      connect();
    }
    return () => {
      if (esRef.current) {
        esRef.current.close();
        esRef.current = null;
      }
      if (retryRef.current) {
        clearTimeout(retryRef.current);
      }
    };
  }, [connect, externalEvents]);

  // ─── Derived data ────────────────────────────────────────────────────────────

  const markers = aggregateEvents(events);
  const statusDot =
    sseStatus === "connected" ? "bg-green-500" :
    sseStatus === "error"     ? "bg-red-500"   :
    sseStatus === "connecting"? "bg-yellow-500" : "bg-gray-500";

  // ─── Render ──────────────────────────────────────────────────────────────────

  return (
    <div
      className="relative w-full rounded-lg overflow-hidden select-none"
      style={{ background: MAP_COLORS.background, height }}
    >
      {/* Status bar */}
      {!compact && (
        <div className="absolute top-3 left-3 z-10 flex items-center gap-2">
          <span className={`inline-block w-2 h-2 rounded-full ${statusDot}`} />
          <span className="text-xs text-slate-400">
            {sseStatus === "connected" && "Live"}
            {sseStatus === "connecting" && "Connecting…"}
            {sseStatus === "error" && "Reconnecting…"}
            {sseStatus === "idle" && "Static"}
          </span>
          {markers.length > 0 && (
            <span className="text-xs text-slate-500 dark:text-slate-400 ml-1">
              {markers.length} origin{markers.length !== 1 ? "s" : ""}
            </span>
          )}
        </div>
      )}

      {/* Legend */}
      {!compact && (
        <div className="absolute top-3 right-3 z-10 flex flex-col gap-1">
          {(["critical", "high", "medium", "low"] as const).map((sev) => (
            <div key={sev} className="flex items-center gap-1.5">
              <span
                className="inline-block w-2.5 h-2.5 rounded-full"
                style={{ background: SEVERITY_COLORS[sev] }}
              />
              <span className="text-xs capitalize text-slate-400">{sev}</span>
            </div>
          ))}
        </div>
      )}

      {/* Map */}
      <ComposableMap
        projection="geoNaturalEarth1"
        style={{ width: "100%", height: "100%" }}
        projectionConfig={{ scale: compact ? 110 : 140 }}
      >
        <rect
          x={0}
          y={0}
          width="100%"
          height="100%"
          fill={MAP_COLORS.ocean}
        />
        <ZoomableGroup zoom={1} minZoom={0.8} maxZoom={4}>
          <Geographies geography={geography}>
            {({ geographies }: { geographies: GeoFeature[] }) =>
              geographies.map((geo: GeoFeature) => (
                <Geography
                  key={geo.rsmKey}
                  geography={geo}
                  fill={MAP_COLORS.land}
                  stroke={MAP_COLORS.borders}
                  strokeWidth={0.5}
                  style={{
                    default: { outline: "none" },
                    hover: { outline: "none", fill: "#243460" },
                    pressed: { outline: "none" },
                  }}
                />
              ))
            }
          </Geographies>

          <AnimatePresence>
            {markers.map((m) => (
              <Marker
                key={m.key}
                coordinates={[m.lng, m.lat]}
                onMouseEnter={(e: React.MouseEvent) => {
                  const rect = (e.currentTarget as SVGElement)
                    .closest("svg")
                    ?.getBoundingClientRect();
                  const x = e.clientX - (rect?.left ?? 0);
                  const y = e.clientY - (rect?.top ?? 0);
                  setTooltip({
                    visible: true,
                    x,
                    y,
                    country: m.country,
                    count: m.count,
                    severity: m.severity,
                  });
                }}
                onMouseLeave={() =>
                  setTooltip((t) => ({ ...t, visible: false }))
                }
              >
                <PulseDot severity={m.severity} size={dotSize(m.count)} />
                {!compact && m.count > 1 && (
                  <text
                    y={-dotSize(m.count) - 4}
                    textAnchor="middle"
                    style={{
                      fontFamily: "monospace",
                      fill: SEVERITY_COLORS[m.severity],
                      fontSize: 9,
                      pointerEvents: "none",
                    }}
                  >
                    {m.count}
                  </text>
                )}
              </Marker>
            ))}
          </AnimatePresence>
        </ZoomableGroup>
      </ComposableMap>

      {/* Tooltip */}
      {tooltip.visible && (
        <div
          className="absolute z-20 pointer-events-none"
          style={{ left: tooltip.x + 12, top: tooltip.y - 10 }}
        >
          <div
            className="rounded-lg px-3 py-2 shadow-xl text-xs"
            style={{
              background: "#0f172a",
              border: `1px solid ${SEVERITY_COLORS[tooltip.severity] ?? "#374151"}`,
              minWidth: 140,
            }}
          >
            <p className="font-bold text-white mb-1">{tooltip.country}</p>
            <p className="text-slate-400">
              Attacks:{" "}
              <span className="font-mono text-white">{tooltip.count}</span>
            </p>
            <p className="text-slate-400">
              Severity:{" "}
              <span
                className="font-semibold capitalize"
                style={{ color: SEVERITY_COLORS[tooltip.severity] ?? "#fff" }}
              >
                {tooltip.severity}
              </span>
            </p>
          </div>
        </div>
      )}

      {/* Empty state */}
      {markers.length === 0 && (
        <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
          <p className="text-slate-500 dark:text-slate-400 text-sm">No attack origins in the last 5 minutes</p>
          {sseStatus === "connecting" && (
            <p className="text-slate-600 text-xs mt-1">Connecting to threat stream…</p>
          )}
        </div>
      )}
    </div>
  );
}

export default ThreatWorldMap;
