// Types for the agent's proxy module, which the SERVER reuses (server/lib/egressProxy.ts)
// so the box has one answer to "which proxy, and how". The runtime is exsiem-proxy.js.
import type { Agent as HttpsAgent } from "https";

export interface ApplyProxyResult<T> { options: T; proxied: boolean; proxy: URL | null }
export function noProxyMatches(noProxy: string | undefined, host: string, port: string | number): boolean;
export function resolveProxy(targetUrl: string, env: NodeJS.ProcessEnv | Record<string, string | undefined>, cfgProxy: string | null | undefined): URL | null;
export function proxyAuthHeader(proxyUrl: URL | null | undefined): string | null;
export function createTunnelAgent(proxyUrl: URL, tlsOptions?: Record<string, unknown>): HttpsAgent;
export function applyProxy<T extends Record<string, any>>(options: T, targetUrl: string, env: NodeJS.ProcessEnv | Record<string, string | undefined>, cfgProxy: string | null | undefined): ApplyProxyResult<T>;
export function describeProxy(targetUrl: string, env: NodeJS.ProcessEnv | Record<string, string | undefined>, cfgProxy: string | null | undefined): string;
