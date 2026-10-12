/**
 * A field name as SQL: a quoted column, or a path into the JSONB payload.
 *
 * Lifted out of server/exqlEngine.ts, which sits at its module-size baseline
 * (tests/module-size-ratchet.test.ts), so a change in this area pays for itself
 * instead of raising a cap. Pure: no table, no tenant, no clock.
 *
 * Case matters in the JSONB path and is preserved verbatim — the normalizer
 * stores a vendor's own key, so `np.winlog.event_data.SubjectUserName` is a
 * different key from `…subjectusername`. The resolver that produces these names
 * canonicalizes through the field catalogue (see canonicalCatalogFieldName);
 * this builder must not fold anything.
 *
 * #StumpIndustriesLLC;)
 */
import { FIELD_TO_DB_COL } from "./exqlLogColumns";

/** The security_logs column a field name is stored in. */
export function dbColName(field: string): string {
  return FIELD_TO_DB_COL[field] ?? field;
}

export function fieldSqlExpr(field: string): string {
  if (field.startsWith("np.")) {
    const rawPath = field.slice(3).replace(/\./g, ",");
    if (!/^[a-zA-Z0-9_,]+$/.test(rawPath)) return `"source"`;
    return `normalized_payload #>> '{${rawPath}}'`;
  }
  if (field.startsWith("rp.")) {
    const rawPath = field.slice(3).replace(/\./g, ",");
    if (!/^[a-zA-Z0-9_,]+$/.test(rawPath)) return `"source"`;
    return `raw_payload #>> '{${rawPath}}'`;
  }
  return `"${dbColName(field)}"`;
}
