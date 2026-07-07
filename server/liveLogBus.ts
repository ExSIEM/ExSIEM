/**
 * Live Log Bus — SSE-based real-time log streaming
 *
 * Publishers call `publishLog(tenantId, entry)` when a log is written.
 * Consumers connect to GET /api/logs/live and receive a JSON stream.
 * Each SSE connection is filtered to the authenticated tenant.
 */

import { EventEmitter } from "events";
import type { Response } from "express";
import { createChildLogger } from "./logger";

const busLog = createChildLogger("live-log-bus");

export interface LiveLogEntry {
  id?: string;
  timestamp: string;
  level: string;
  category: string;
  source: string;
  message: string;
  sourceIp?: string;
  tenantId: string;
}

// Per-tenant emitters — avoids cross-tenant data leakage
const tenantEmitters = new Map<string, EventEmitter>();

function getEmitter(tenantId: string): EventEmitter {
  let emitter = tenantEmitters.get(tenantId);
  if (!emitter) {
    emitter = new EventEmitter();
    emitter.setMaxListeners(200);
    tenantEmitters.set(tenantId, emitter);
  }
  return emitter;
}

/** Called by batchLogWriter / realtimePipeline after each log insert */
export function publishLog(tenantId: string, entry: LiveLogEntry): void {
  const emitter = tenantEmitters.get(tenantId);
  if (emitter && emitter.listenerCount("log") > 0) {
    emitter.emit("log", entry);
  }
}

/** Attach an SSE response to receive logs for a tenant */
export function subscribeLiveLogs(
  tenantId: string,
  res: Response,
  opts: { levelFilter?: string; categoryFilter?: string; searchFilter?: string }
): () => void {
  const emitter = getEmitter(tenantId);

  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  res.flushHeaders();

  // Send a heartbeat every 15s to keep connection alive through proxies
  const heartbeat = setInterval(() => {
    res.write(": heartbeat\n\n");
  }, 15_000);

  const handler = (entry: LiveLogEntry) => {
    // Apply filters
    if (opts.levelFilter && entry.level !== opts.levelFilter) return;
    if (opts.categoryFilter && entry.category !== opts.categoryFilter) return;
    if (opts.searchFilter) {
      const q = opts.searchFilter.toLowerCase();
      if (!entry.message?.toLowerCase().includes(q) && !entry.source?.toLowerCase().includes(q)) return;
    }
    res.write(`data: ${JSON.stringify(entry)}\n\n`);
  };

  emitter.on("log", handler);
  busLog.debug("Live log subscriber attached", { tenantId, listeners: emitter.listenerCount("log") });

  // The caller wires this teardown onto BOTH req.on("close") and res.on("close"),
  // so it fires twice per disconnect. It MUST be idempotent: a second run that
  // recomputed listenerCount on the (now-detached) emitter could see 0 and delete
  // a DIFFERENT, newer emitter created for a same-tenant reconnect in between —
  // silently killing live-log delivery for that new subscriber. Guard with a
  // once-flag, and only delete the map entry if it still points at THIS emitter.
  let closed = false;
  return () => {
    if (closed) return;
    closed = true;
    clearInterval(heartbeat);
    emitter.off("log", handler);
    const remaining = emitter.listenerCount("log");
    busLog.debug("Live log subscriber detached", { tenantId, listeners: remaining });
    // Garbage-collect tenant emitters that have no remaining subscribers.
    // Without this, every tenant that ever opened a live-logs panel keeps
    // an EventEmitter alive forever in tenantEmitters — small-but-real leak
    // for MSSP installs that cycle through many tenants over the lifetime
    // of a server process.
    if (remaining === 0 && tenantEmitters.get(tenantId) === emitter) {
      tenantEmitters.delete(tenantId);
    }
  };
}

/** Total active subscribers across all tenants */
export function liveSubscriberCount(): number {
  let total = 0;
  for (const emitter of tenantEmitters.values()) {
    total += emitter.listenerCount("log");
  }
  return total;
}
