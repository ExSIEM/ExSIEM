/**
 * `.partial()` with the PATCH semantics zod 3 had.
 *
 * zod 4 applies a field's `.default()` even under `.partial()` and `.optional()`:
 * `z.object({ threshold: z.number().default(1) }).partial().parse({})` is
 * `{ threshold: 1 }`, where zod 3 answered `{}`. Every PATCH route here is written
 * as `createSchema.partial()` and writes whatever the parse returns, so on zod 4 a
 * PATCH that renamed a correlation rule also reset its threshold to 1 and its
 * conditions to [] (tests/correlation-rule-versions.test.ts caught it the day zod 4
 * landed). A PATCH may only touch the fields it names.
 *
 * This makes every key optional AND leaves a missing or undefined key undefined,
 * by taking the `.default()` / `.prefault()` off each field before wrapping it in
 * `.optional()` — looking through `.optional()`, `.nullable()`, `.readonly()` and
 * the input side of a `.transform()` pipe — and keeping every check (`.refine`,
 * `.superRefine`) that sat on top of the default, so a field that IS sent is
 * validated exactly as before. The object's unknown-key policy (`.strict()`,
 * `.passthrough()`, a catchall) is kept, because the result is built with
 * `.extend()` on the object itself.
 *
 * Gate: tests/a-patch-leaves-the-fields-it-does-not-name-alone.test.ts
 */
import { z } from "zod";

type Wrapper = { type: string; innerType?: z.ZodType; in?: z.ZodType; out?: z.ZodType; checks?: unknown[] };

/** `schema` with the checks of `from` re-attached (a refine on a wrapper survives rebuilding it). */
function carryChecks(schema: z.ZodType, from: Wrapper): z.ZodType {
  const checks = (from.checks ?? []) as Parameters<z.ZodType["check"]>;
  return checks.length ? schema.check(...checks) : schema;
}

/** The same schema without any `.default()` / `.prefault()` in its wrapper chain. */
export function withoutDefault(field: z.ZodType): z.ZodType {
  const def = (field as unknown as { def: Wrapper }).def;
  switch (def.type) {
    case "default":
    case "prefault":
      return carryChecks(withoutDefault(def.innerType!), def);
    case "optional": {
      const inner = withoutDefault(def.innerType!);
      return inner === def.innerType ? field : carryChecks(inner.optional(), def);
    }
    case "nullable": {
      const inner = withoutDefault(def.innerType!);
      return inner === def.innerType ? field : carryChecks(inner.nullable(), def);
    }
    case "readonly": {
      const inner = withoutDefault(def.innerType!);
      return inner === def.innerType ? field : carryChecks(inner.readonly(), def);
    }
    case "pipe": {
      const input = withoutDefault(def.in!);
      return input === def.in ? field : carryChecks(input.pipe(def.out!), def);
    }
    default:
      return field;
  }
}

/**
 * Every key optional, and a key the caller leaves out stays out: the shape of a
 * PATCH body. Typed exactly as zod's own `.partial()`.
 */
export function partialForPatch<T extends z.ZodRawShape, C extends z.core.$ZodObjectConfig>(
  schema: z.ZodObject<T, C>,
): z.ZodObject<{ [K in keyof T]: z.ZodOptional<T[K]> }, C> {
  const shape: Record<string, z.ZodType> = {};
  for (const [key, field] of Object.entries(schema.shape as unknown as Record<string, z.ZodType>)) {
    shape[key] = withoutDefault(field).optional();
  }
  return schema.extend(shape as unknown as T) as unknown as z.ZodObject<{ [K in keyof T]: z.ZodOptional<T[K]> }, C>;
}
