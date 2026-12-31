// Types for seclog-events.mjs, which the server imports for the Log Simulator.
// The estate itself (devices, formats, campaigns) is seclog-estate.mjs; the
// clock, RNG and indicator pool are seclog-core.mjs.
export function setClock(fn: (() => Date) | null): void;
export function now(): Date;
export function seedRng(seed: number | null | undefined): void;
export function rnd(): number;
export function ri(min: number, max: number): number;
export function pick<T>(arr: readonly T[]): T;
export function chance(p: number): boolean;
export const HOSTS: Record<string, string[]>;
export const ALL_HOSTS: string[];
export const IOC_POOL: { ip: string[]; domain: string[]; hash: string[]; url: string[] };
export function buildIocPool(count: number): void;
export const FAMILIES: ReadonlyArray<{ key: string; weight: number; label: string; description: string; fn: (useIoc: boolean) => string }>;
export const FAMILY_KEYS: string[];
export function backgroundEvent(useIoc: boolean, families?: readonly string[]): string;
export const CAMPAIGNS: ReadonlyArray<[string, () => string[]]>;
export const CAMPAIGN_INFO: Record<string, { label: string; description: string }>;
export function envelope(line: string, at: Date, fallbackHost?: string): string;
/** A device the generator names, the product it is ("Palo Alto Networks PA-3220 firewall (PAN-OS)") and its group ("network", "identity", …). */
export interface SeclogDevice { name: string; kind: string; group: string; }
export const DEVICES: SeclogDevice[];
export const DEVICE_ADDRESS_BLOCK: string;
/** The loopback address a device sends from (127.77.0.x), or null for an unknown name. */
export function deviceAddress(name: string): string | null;
/** "pa-edge-01 — Palo Alto Networks PA-3220 firewall (PAN-OS)" */
export function deviceSourceName(name: string): string;
/** The hostname in a framed line's syslog header (RFC 3164 or 5424), or null. */
export function deviceOf(line: string): string | null;
export function isLoopbackTarget(host: string): boolean;
export function loopbackTarget(host: string): string;
