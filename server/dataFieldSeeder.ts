/**
 * Install the built-in data-field catalog on startup.
 *
 * WHY THIS EXISTS. The catalog in dataFieldCatalog.ts is the product's field
 * vocabulary — the names analysts search, correlate and write detections
 * against — and until now the ONLY thing that ever copied it into the
 * data_fields table was a button on the Data Fields page. Nothing seeded it at
 * startup, no migration inserted it, and no seeder mentioned it. So a fresh
 * install had ZERO built-in fields until somebody happened to press "Seed
 * Standard Fields", and an install that pressed it once was frozen at whatever
 * the catalog held that day.
 *
 * That is not hypothetical. The catalog was 82 entries when it was an inline
 * array in the seed route, grew to 594 in 1c3cc123 and is 1,065 now. A
 * production install seeded before that commit still showed 82 while every
 * release note, the README and the page's own subtitle said a thousand plus.
 * The count was wrong for months and nothing in the product could say so,
 * because nothing compared what shipped against what was installed.
 *
 * WHAT THIS DOES. On boot, top the global catalog up to whatever the source
 * ships. Additive only: it inserts the names that are missing and touches
 * nothing that exists, so it is safe on every restart and cheap when there is
 * nothing to do (one SELECT of field names).
 *
 * GLOBAL SCOPE, deliberately. Rows land with tenant_id NULL, which every tenant
 * can see. The catalog is the product's vocabulary, not one customer's, and
 * seeding per tenant would multiply a thousand rows by the tenant count and
 * still leave a new tenant empty. The manual button keeps its own behaviour for
 * topping up a single tenant.
 *
 * "ALREADY THERE" MEANS ANY GLOBAL ROW OF THAT NAME, not just a built-in one.
 * The seed route checks `is_built_in`, which would let a hand-made global field
 * called `source.ip` collect a second, identical-named row here. There is no
 * unique constraint on (tenant_id, field_name) to catch that — the route's
 * onConflictDoNothing has no conflict target and does nothing — so this module
 * does the checking itself.
 *
 * CONCURRENCY. Every node's worker 1 runs the startup seeds, so on a
 * multi-node cluster several of them race, and with no unique constraint a race
 * inserts duplicate rows rather than failing. The read and the writes therefore
 * happen under a transaction-scoped advisory lock: the second node blocks,
 * then finds nothing missing. Same reasoning, and the same mechanism, as
 * aiFeedbackService.ts.
 *
 * The store is injected so tests/data-field-catalog-installed.test.ts can drive
 * every path — empty install, partial install, already complete, and two
 * seeders racing — without a database.
 *
 * #StumpIndustriesLLC;)
 */
import { sql, isNull } from "drizzle-orm";
import { dataFields } from "@shared/schema";
import { BUILT_IN_DATA_FIELDS, type BuiltInDataField } from "./dataFieldCatalog";
import { createChildLogger } from "./logger";

// ./db throws at import time without DATABASE_URL, and the point of injecting
// the store is that the gate can drive every path with no database at all. So
// the connection is resolved when the real store is first used, not when this
// module is loaded.
type Db = typeof import("./db")["db"];

const seedLog = createChildLogger("data-field-seed");

/** One advisory-lock key for the whole catalog seed; see CONCURRENCY above. */
export const SEED_LOCK_KEY = "exsiem:data-field-catalog-seed";

/**
 * Rows per INSERT. A single VALUES list of the whole catalog is past what some
 * pg setups accept in one statement (each row carries ~14 parameters).
 */
export const SEED_CHUNK = 100;

export interface DataFieldSeedStore {
  /** Run fn with the seed lock held, so two seeders cannot interleave. */
  runExclusive<T>(fn: () => Promise<T>): Promise<T>;
  /** Every field name already present in GLOBAL scope, built-in or not. */
  installedGlobalNames(): Promise<string[]>;
  /** Insert these catalog entries as global built-ins. */
  insertGlobal(rows: BuiltInDataField[]): Promise<void>;
}

export interface SeedResult {
  /** Rows inserted by this run. */
  seeded: number;
  /** Catalog entries that were already installed. */
  skipped: number;
  /** Size of the catalog this build ships. */
  total: number;
}

/**
 * Top the global catalog up to `catalog`. Pure orchestration over the store —
 * no drizzle, no database, so the gate can exercise it directly.
 */
export async function seedBuiltInDataFields(
  store: DataFieldSeedStore,
  catalog: readonly BuiltInDataField[] = BUILT_IN_DATA_FIELDS,
): Promise<SeedResult> {
  return store.runExclusive(async () => {
    const installed = new Set(await store.installedGlobalNames());
    const missing = catalog.filter((f) => !installed.has(f.fieldName));
    for (let i = 0; i < missing.length; i += SEED_CHUNK) {
      await store.insertGlobal(missing.slice(i, i + SEED_CHUNK));
    }
    return { seeded: missing.length, skipped: catalog.length - missing.length, total: catalog.length };
  });
}

/** The real store: one transaction, the advisory lock, then read and write on it. */
export function dbDataFieldSeedStore(): DataFieldSeedStore {
  // Set for the duration of runExclusive so the read and the inserts run on the
  // same connection that holds the lock.
  let handle: Db | null = null;
  const on = (): Db => {
    if (!handle) throw new Error("data-field seed store used outside runExclusive");
    return handle;
  };
  return {
    async runExclusive<T>(fn: () => Promise<T>): Promise<T> {
      const { db } = await import("./db");
      return db.transaction(async (tx: Db) => {
        await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${SEED_LOCK_KEY}))`);
        handle = tx;
        try { return await fn(); } finally { handle = null; }
      });
    },
    async installedGlobalNames(): Promise<string[]> {
      const rows = await on().select({ fieldName: dataFields.fieldName })
        .from(dataFields)
        .where(isNull(dataFields.tenantId));
      return rows.map((r: { fieldName: string }) => r.fieldName);
    },
    async insertGlobal(rows: BuiltInDataField[]): Promise<void> {
      await on().insert(dataFields).values(rows.map((field) => ({
        ...field,
        tenantId: null,
        isBuiltIn: true,
        detectedBy: "system",
        sampleValues: field.sampleValues ?? null,
      } as any)));
    },
  };
}

/**
 * Startup entry point. Never throws: a database that is not ready yet must not
 * stop the process from booting, and the next restart tops up.
 */
export async function seedBuiltInDataFieldsOnStartup(): Promise<SeedResult> {
  try {
    const result = await seedBuiltInDataFields(dbDataFieldSeedStore());
    if (result.seeded > 0) {
      seedLog.info(`Installed ${result.seeded} built-in data field(s); the catalog ships ${result.total}`);
    }
    return result;
  } catch (e: any) {
    seedLog.warn(`data-field catalog seed skipped: ${e?.message ?? String(e)}`, { stack: e?.stack });
    return { seeded: 0, skipped: 0, total: BUILT_IN_DATA_FIELDS.length };
  }
}
