import { useEffect, useMemo, useRef, useState, useCallback, createContext, useContext } from "react";
import type { ReactNode } from "react";

type MessageHandler = (data: any) => void;

interface WebSocketMessage {
  type: string;
  payload: any;
  tenantId?: string;
  timestamp: string;
}

interface WebSocketContextValue {
  isConnected: boolean;
  lastMessage: WebSocketMessage | null;
  connectionError: string | null;
  subscribe: (messageType: string, handler: MessageHandler) => () => void;
  subscribeToChannel: (channel: string) => void;
  unsubscribeFromChannel: (channel: string) => void;
  send: (type: string, payload: any) => void;
}

const WebSocketContext = createContext<WebSocketContextValue | null>(null);

let globalWs: WebSocket | null = null;
// Set when the socket is closed on purpose (identity change, logout) so the
// onclose handler does not schedule a reconnect: a logged-out tab otherwise
// reopened /ws → 401 → onclose → retry every ≤30 s for as long as it lived.
let manualClose = false;
let globalHandlers: Map<string, Set<MessageHandler>> = new Map();
let connectionState = { isConnected: false, error: null as string | null };
let stateListeners: Set<() => void> = new Set();
let pendingSubscriptions: Set<string> = new Set();
let activeSubscriptions: Set<string> = new Set();

function notifyStateChange() {
  stateListeners.forEach(listener => listener());
}

export function WebSocketProvider({ children, userId, tenantId }: { 
  children: ReactNode; 
  userId?: string;
  tenantId?: string;
}) {
  const [isConnected, setIsConnected] = useState(connectionState.isConnected);
  // lastMessage is exposed on the context for API compatibility but is NOT React
  // state: this Provider wraps the whole app, so calling setState on every inbound
  // WebSocket message (alerts, rule matches, live feed) re-rendered the ENTIRE
  // tree per message. On a live SOC dashboard left open for hours that is a
  // continuous re-render storm that makes the UI progressively sluggish and
  // unresponsive ("serious UI issues after time"). Message delivery to interested
  // components already flows through the globalHandlers registry (subscribe()),
  // which does not depend on this value, so a ref keeps the field available
  // without dragging the whole app through a render on every packet.
  const lastMessageRef = useRef<WebSocketMessage | null>(null);
  const [connectionError, setConnectionError] = useState<string | null>(connectionState.error);
  const reconnectAttemptsRef = useRef(0);
  const reconnectTimeoutRef = useRef<NodeJS.Timeout | null>(null);
  const reconnectInterval = 5000; // base backoff; grows exponentially up to 30s

  const connect = useCallback(() => {
    if (globalWs?.readyState === WebSocket.OPEN || globalWs?.readyState === WebSocket.CONNECTING) {
      return;
    }

    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${protocol}//${window.location.host}/ws`;

    try {
      const ws = new WebSocket(wsUrl);
      globalWs = ws;

      ws.onopen = () => {
        connectionState.error = null;
        setConnectionError(null);
        reconnectAttemptsRef.current = 0;
        notifyStateChange();
      };

      ws.onmessage = (event) => {
        try {
          const message: WebSocketMessage = JSON.parse(event.data);
          lastMessageRef.current = message; // no setState → no per-message app-wide re-render

          if (message.type === "authenticated") {
            connectionState.isConnected = true;
            connectionState.error = null;
            setIsConnected(true);
            setConnectionError(null);
            
            const allChannelsToSubscribe = new Set([...Array.from(pendingSubscriptions), ...Array.from(activeSubscriptions)]);
            allChannelsToSubscribe.forEach((channel) => {
              if (globalWs?.readyState === WebSocket.OPEN) {
                globalWs.send(JSON.stringify({
                  type: "subscribe",
                  channel,
                }));
              }
            });
            pendingSubscriptions.clear();
          }

          if (message.type === "auth_required") {
            connectionState.isConnected = false;
            connectionState.error = "Authentication required";
            setIsConnected(false);
            setConnectionError("Authentication required");
          }

          const handlers = globalHandlers.get(message.type);
          if (handlers) {
            handlers.forEach((handler) => handler(message.payload));
          }

          const allHandlers = globalHandlers.get("*");
          if (allHandlers) {
            allHandlers.forEach((handler) => handler(message));
          }
        } catch (error) {
          console.error("WebSocket message parse error:", error);
        }
      };

      ws.onclose = () => {
        connectionState.isConnected = false;
        setIsConnected(false);
        globalWs = null;
        if (manualClose) { manualClose = false; notifyStateChange(); return; }
        
        activeSubscriptions.forEach((channel) => {
          pendingSubscriptions.add(channel);
        });
        
        notifyStateChange();

        // Reconnect indefinitely with capped exponential backoff. The old hard
        // cap of 10 attempts left the live feed permanently dead after a ~50s
        // outage (slow restart/migration): once attempts hit the cap, onclose
        // stopped scheduling, so onopen could never fire to reset the counter and
        // alerts/RULE_MATCH events silently stopped forever. Back off up to 30s;
        // reconnectAttemptsRef resets to 0 in onopen on a successful connect.
        const attempt = reconnectAttemptsRef.current++;
        const delay = Math.min(reconnectInterval * Math.pow(2, Math.min(attempt, 4)), 30000);
        reconnectTimeoutRef.current = setTimeout(() => {
          connect();
        }, delay);
      };

      ws.onerror = () => {
        connectionState.error = "Connection error occurred";
        setConnectionError("Connection error occurred");
        notifyStateChange();
      };
    } catch (error) {
      console.error("WebSocket connection failed:", error);
      connectionState.error = "Failed to connect";
      setConnectionError("Failed to connect");
      notifyStateChange();
    }
  }, [userId, tenantId]);

  // The socket is a module singleton and connect() early-returns while it is
  // OPEN, so a different user signing in on the same tab (session expiry →
  // re-login without a reload) kept receiving the PREVIOUS user's tenant feed
  // until the server's periodic revalidation (up to ~5 min). Close it whenever
  // the identity changes so the next connect() authenticates as the new user.
  const lastUserRef = useRef<string | null | undefined>(undefined);
  useEffect(() => {
    if (lastUserRef.current !== undefined && lastUserRef.current !== (userId ?? null) && globalWs) {
      manualClose = true;
      try { globalWs.close(); } catch { manualClose = false; /* already closed */ }
      globalWs = null;
    }
    if (!userId && reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current);
      reconnectTimeoutRef.current = null;
    }
    lastUserRef.current = userId ?? null;
    if (userId) {
      connect();
    }

    return () => {
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current);
      }
    };
  }, [userId, connect]);

  const subscribe = useCallback((messageType: string, handler: MessageHandler) => {
    if (!globalHandlers.has(messageType)) {
      globalHandlers.set(messageType, new Set());
    }
    globalHandlers.get(messageType)!.add(handler);

    return () => {
      globalHandlers.get(messageType)?.delete(handler);
    };
  }, []);

  const subscribeToChannel = useCallback((channel: string) => {
    activeSubscriptions.add(channel);
    if (globalWs?.readyState === WebSocket.OPEN && connectionState.isConnected) {
      globalWs.send(JSON.stringify({
        type: "subscribe",
        channel,
      }));
    } else {
      pendingSubscriptions.add(channel);
    }
  }, []);

  const unsubscribeFromChannel = useCallback((channel: string) => {
    activeSubscriptions.delete(channel);
    pendingSubscriptions.delete(channel);
    if (globalWs?.readyState === WebSocket.OPEN) {
      globalWs.send(JSON.stringify({
        type: "unsubscribe",
        channel,
      }));
    }
  }, []);

  const send = useCallback((type: string, payload: any) => {
    if (globalWs?.readyState === WebSocket.OPEN) {
      globalWs.send(JSON.stringify({ type, ...payload }));
    }
  }, []);

  // Memoize the context value so its identity is stable across Provider re-renders.
  // Without this, `value` was a fresh object every render, so every consumer
  // re-rendered and every `useEffect([..., ws])` (e.g. useRealtimeUpdates)
  // re-ran — tearing down and re-establishing all subscriptions — on each render.
  // The callbacks are useCallback-stable, so this only changes when the connection
  // state actually changes (rare), not on every inbound message.
  const value = useMemo<WebSocketContextValue>(() => ({
    isConnected,
    lastMessage: lastMessageRef.current,
    connectionError,
    subscribe,
    subscribeToChannel,
    unsubscribeFromChannel,
    send,
  }), [isConnected, connectionError, subscribe, subscribeToChannel, unsubscribeFromChannel, send]);

  return (
    <WebSocketContext.Provider value={value}>
      {children}
    </WebSocketContext.Provider>
  );
}

export function useWebSocket() {
  const context = useContext(WebSocketContext);
  
  if (!context) {
    return {
      isConnected: false,
      lastMessage: null,
      connectionError: null,
      subscribe: () => () => {},
      subscribeToChannel: () => {},
      unsubscribeFromChannel: () => {},
      send: () => {},
    };
  }
  
  return context;
}

export function useRealtimeUpdates(channels: string[] = []) {
  const ws = useWebSocket();
  const [updates, setUpdates] = useState<WebSocketMessage[]>([]);

  // Key on the channel CONTENTS, not the array identity — callers routinely pass
  // an inline `["a","b"]` literal (new reference every render), which would
  // otherwise unsubscribe+resubscribe every single render.
  const channelKey = channels.join(",");
  useEffect(() => {
    channels.forEach((channel) => {
      ws.subscribeToChannel(channel);
    });

    return () => {
      channels.forEach((channel) => {
        ws.unsubscribeFromChannel(channel);
      });
    };
    // The dependency list is intentionally narrower than what the effect reads.
  }, [channelKey, ws]);

  useEffect(() => {
    const unsubscribers = [
      ws.subscribe("threat:new", (payload) => {
        setUpdates((prev) => [...prev.slice(-49), { type: "threat:new", payload, timestamp: new Date().toISOString() }]);
      }),
      ws.subscribe("offense:created", (payload) => {
        setUpdates((prev) => [...prev.slice(-49), { type: "offense:created", payload, timestamp: new Date().toISOString() }]);
      }),
      ws.subscribe("offense:updated", (payload) => {
        setUpdates((prev) => [...prev.slice(-49), { type: "offense:updated", payload, timestamp: new Date().toISOString() }]);
      }),
      ws.subscribe("alert:new", (payload) => {
        setUpdates((prev) => [...prev.slice(-49), { type: "alert:new", payload, timestamp: new Date().toISOString() }]);
      }),
      ws.subscribe("playbook:executed", (payload) => {
        setUpdates((prev) => [...prev.slice(-49), { type: "playbook:executed", payload, timestamp: new Date().toISOString() }]);
      }),
    ];

    return () => {
      unsubscribers.forEach((unsub) => unsub());
    };
  }, [ws]);

  return {
    ...ws,
    updates,
    clearUpdates: () => setUpdates([]),
  };
}
