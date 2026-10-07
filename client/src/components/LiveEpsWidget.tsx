import { useState, useEffect, useRef } from 'react';
import { useAuth } from '@/hooks/useAuth';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Activity, Zap, Server } from 'lucide-react';
import { motion } from 'framer-motion';
import { LineChart, Line, ResponsiveContainer, Tooltip, XAxis } from 'recharts';
import { formatNumber, formatTime } from "@/lib/clock";

interface IngestMetrics {
  eps: number;
  peakEps: number;
  totalEnqueued: number;
  totalWritten: number;
  totalDropped: number;
  queueDepth: number;
  workerCount: number;
  ts: number;
}

interface Props {
  compact?: boolean; // small version for dashboards
}

export function LiveEpsWidget({ compact = false }: Props) {
  const [metrics, setMetrics] = useState<IngestMetrics | null>(null);
  // The instant is kept raw and formatted by the tooltip, so a clock change
  // reaches points already on the sparkline.
  const [history, setHistory] = useState<{ time: number; eps: number }[]>([]);
  const [connected, setConnected] = useState(false);
  const esRef = useRef<EventSource | null>(null);

  // /api/stream/ingest-metrics is admin-only (node-wide ingest counters), but
  // this widget mounted for EVERY role — the sidebar renders it on every page,
  // plus the home and SOC pages. A viewer's EventSource was refused, onerror
  // fired, and the capped-backoff reconnect below retried it forever: a denied
  // request every few seconds for the whole session, on every navigation, for a
  // stream that can never yield them anything (exsiem-v83-002).
  //
  // Gated HERE rather than at the three call sites, so a fourth mount added
  // later inherits the check instead of reintroducing the loop.
  const { user } = useAuth();
  const role = (user as any)?.role;
  const mayStream = role === 'admin' || role === 'superadmin';

  useEffect(() => {
    if (!mayStream) return;
    let retryDelay = 1000;
    // The reconnect timer must be tracked and the whole loop gated on
    // `disposed`: an untracked setTimeout(connect) pending at unmount fired
    // afterwards, opened an EventSource nobody could ever close, and its own
    // onerror kept the zombie reconnecting forever (this widget mounts in the
    // sidebar, so every navigation during a backend outage stacked another one).
    let disposed = false;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;

    function connect() {
      if (disposed) return;
      const es = new EventSource('/api/stream/ingest-metrics');
      esRef.current = es;

      es.onopen = () => { setConnected(true); retryDelay = 1000; };

      es.onmessage = (e) => {
        try {
          const data: IngestMetrics = JSON.parse(e.data);
          setMetrics(data);
          // Compact mode renders no sparkline — accumulating history there just
          // burned an extra allocation + render every 2s (the sidebar instance
          // is mounted app-wide).
          if (!compact) {
            setHistory(prev => {
              const next = [...prev.slice(-29), { time: data.ts, eps: data.eps }];
              return next;
            });
          }
        } catch {}
      };

      es.onerror = () => {
        setConnected(false);
        es.close();
        if (disposed) return;
        retryTimer = setTimeout(connect, retryDelay);
        retryDelay = Math.min(retryDelay * 2, 30000);
      };
    }

    connect();
    return () => {
      disposed = true;
      if (retryTimer) clearTimeout(retryTimer);
      esRef.current?.close();
      esRef.current = null;
    };
  }, [compact, mayStream]);

  // Render nothing rather than a permanently disconnected widget: a "Live EPS"
  // tile frozen at 0 with a dead indicator is a health claim nobody measured,
  // the same reason the server omits withheld counters instead of zeroing them.
  if (!mayStream) return null;

  const formatEps = (n: number) => {
    if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
    if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
    return n.toFixed(0);
  };

  const formatTotal = (n: number) => {
    if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(1)}B`;
    if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
    if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
    return formatNumber(n);
  };

  const epsColor = metrics ? (
    metrics.eps > 100_000 ? '#10b981' :
    metrics.eps > 10_000 ? '#3b82f6' :
    metrics.eps > 1_000 ? '#f59e0b' : '#6b7280'
  ) : '#6b7280';

  if (compact) {
    return (
      <div className="flex items-center gap-3 p-3 rounded-lg bg-card border">
        <div className="relative">
          <Activity className="h-5 w-5 text-emerald-400" />
          {connected && (
            <span className="absolute -top-0.5 -right-0.5 h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
          )}
        </div>
        <div>
          <div className="text-xs text-muted-foreground">Live EPS</div>
          <motion.div
            key={metrics?.eps}
            initial={{ scale: 1.2, color: '#10b981' }}
            animate={{ scale: 1, color: epsColor }}
            className="text-lg font-bold font-mono"
          >
            {metrics ? formatEps(metrics.eps) : '—'}
          </motion.div>
        </div>
        {metrics && (
          <div className="ml-auto text-right">
            <div className="text-xs text-muted-foreground">Peak</div>
            <div className="text-sm font-mono text-muted-foreground">{formatEps(metrics.peakEps)}</div>
          </div>
        )}
      </div>
    );
  }

  return (
    <Card className="overflow-hidden">
      <CardHeader className="pb-2">
        <div className="flex items-center justify-between">
          <CardTitle className="text-sm flex items-center gap-2">
            <Zap className="h-4 w-4 text-emerald-400" />
            Live Ingest Rate
          </CardTitle>
          <div className="flex items-center gap-2">
            <span className={`h-2 w-2 rounded-full ${connected ? 'bg-emerald-400 animate-pulse' : 'bg-gray-500'}`} />
            <span className="text-xs text-muted-foreground">{connected ? 'Live' : 'Connecting...'}</span>
          </div>
        </div>
      </CardHeader>
      <CardContent className="pb-3">
        {/* Big EPS number */}
        <div className="flex items-end gap-4 mb-4">
          <div>
            <motion.div
              key={Math.floor((metrics?.eps || 0) / 100)}
              initial={{ scale: 1.1 }}
              animate={{ scale: 1 }}
              className="text-4xl font-bold font-mono tabular-nums"
              style={{ color: epsColor }}
            >
              {metrics ? formatEps(metrics.eps) : '—'}
            </motion.div>
            <div className="text-xs text-muted-foreground mt-1">events / second</div>
          </div>
          <div className="mb-1">
            <div className="text-sm text-muted-foreground">Peak</div>
            <div className="text-lg font-semibold font-mono" style={{ color: epsColor }}>
              {metrics ? formatEps(metrics.peakEps) : '—'}
            </div>
          </div>
          {metrics && (
            <div className="ml-auto mb-1 text-right">
              <div className="text-xs text-muted-foreground">Workers</div>
              <div className="flex items-center gap-1 justify-end">
                <Server className="h-3 w-3 text-blue-400" />
                <span className="text-sm font-mono">{metrics.workerCount}</span>
              </div>
            </div>
          )}
        </div>

        {/* Sparkline */}
        {history.length > 1 && (
          <ResponsiveContainer width="100%" height={60}>
            <LineChart data={history}>
              {/* No re-animation: a new history array arrives every 2s and an
                  animated Line replays its ~1.5s tween each time — a nearly
                  continuous main-thread animation. */}
              <Line type="monotone" dataKey="eps" stroke={epsColor} strokeWidth={2} dot={false} isAnimationActive={false} />
              <Tooltip
                contentStyle={{ background: '#0a0f1e', border: '1px solid #2a3a5c', borderRadius: 6, fontSize: 11 }}
                formatter={(v: number) => [formatEps(v), 'EPS']}
                labelFormatter={(v: number) => formatTime(v)}
              />
              <XAxis dataKey="time" tick={false} />
            </LineChart>
          </ResponsiveContainer>
        )}

        {/* Stats row */}
        {metrics && (
          <div className="grid grid-cols-3 gap-2 mt-3 pt-3 border-t border-border/50">
            <div className="text-center">
              <div className="text-xs text-muted-foreground">Total Ingested</div>
              <div className="text-sm font-semibold font-mono">{formatTotal(metrics.totalWritten)}</div>
            </div>
            <div className="text-center">
              <div className="text-xs text-muted-foreground">Queue Depth</div>
              <div className={`text-sm font-semibold font-mono ${metrics.queueDepth > 100000 ? 'text-orange-400' : ''}`}>
                {formatTotal(metrics.queueDepth)}
              </div>
            </div>
            <div className="text-center">
              <div className="text-xs text-muted-foreground">Drop Rate</div>
              <div className={`text-sm font-semibold font-mono ${metrics.totalDropped > 0 ? 'text-red-400' : 'text-emerald-400'}`}>
                {metrics.totalDropped > 0 ? formatTotal(metrics.totalDropped) : '0'}
              </div>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
