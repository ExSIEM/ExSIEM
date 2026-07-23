/**
 * Regression guard: the WebSocket provider must not re-render the whole app on
 * every inbound message, and its context value must be referentially stable.
 *
 * The provider (client/src/hooks/use-websocket.tsx) wraps the entire app. A prior
 * version kept `lastMessage` in React state and called setLastMessage() on EVERY
 * inbound WebSocket message, re-rendering the whole tree per packet — a continuous
 * re-render storm that makes a long-lived SOC dashboard progressively sluggish
 * ("serious UI issues after time"). It also rebuilt the context `value` object
 * every render, so every consumer re-rendered and every `useEffect([..., ws])`
 * re-subscribed. This is a source-invariant test (no DOM/renderer needed).
 *
 * Run: npx tsx tests/websocket-rerender.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, resolve } from "path";

const __dirname_ = dirname(fileURLToPath(import.meta.url));
const SRC = readFileSync(resolve(__dirname_, "../client/src/hooks/use-websocket.tsx"), "utf8");

let passed = 0, failed = 0;
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log("  ✅", msg); }
  else { failed++; console.log("  ❌", msg); }
};

// 1. No per-message setState: setLastMessage must be gone entirely.
ok(!/setLastMessage\s*\(/.test(SRC), "no setLastMessage() call (no per-message app-wide re-render)");
ok(!/const\s*\[\s*lastMessage\s*,\s*setLastMessage\s*\]/.test(SRC), "lastMessage is not React state");

// 2. lastMessage is backed by a ref, updated in onmessage.
ok(/lastMessageRef\s*=\s*useRef/.test(SRC), "lastMessage is backed by a ref");
ok(/lastMessageRef\.current\s*=\s*message/.test(SRC), "onmessage updates the ref (not state)");

// 3. The context value is memoized so its identity is stable across renders.
ok(/const\s+value\s*=\s*useMemo</.test(SRC), "context value is wrapped in useMemo");
ok(/useMemo</.test(SRC) && /\[isConnected,\s*connectionError,/.test(SRC),
   "value memo depends on connection state + stable callbacks, not on every render");

// 4. useRealtimeUpdates keys on channel CONTENTS, not the array identity.
ok(/channelKey\s*=\s*channels\.join/.test(SRC) && /\[channelKey,\s*ws\]/.test(SRC),
   "useRealtimeUpdates effect keys on channelKey (no per-render resubscribe on inline arrays)");

console.log("\n═══════════════════════════════════════════════════");
console.log(`  WebSocket re-render guard: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) process.exit(1);
console.log("\n✅ WebSocket provider no longer re-renders the app on every message.");
