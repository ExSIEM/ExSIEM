/**
 * A form resolver whose schema arrives the first time the form validates.
 *
 * WHY. The forms for users, roles, tenants, agents, AI models and assets
 * validate against the insert schemas in shared/schema.ts, so that the form and
 * the server can never disagree about a field. But importing one of those
 * schemas statically made the screen's code depend on the whole module — every
 * table definition plus the database library, 427 KB (95 KB gzipped) — and the
 * screen could not draw until it had arrived, although nothing on it needs a
 * schema until somebody submits a form.
 *
 * `load` is a function that imports the schema and returns it (deriving from it
 * if the form needs to: `.omit(…)`, `.extend(…)`). It runs once, on the first
 * validation; the result is kept. If the download fails the form is told so
 * through a `root` error and a toast, and the next attempt tries again — a form
 * that silently refused to submit is the failure this must not have.
 *
 * Gate: tests/screens-do-not-load-the-database-schema.test.ts
 */
import { zodResolver } from "@hookform/resolvers/zod";
import type { FieldValues, Resolver, ResolverResult } from "react-hook-form";
import type { z } from "zod";
import { toast } from "@/hooks/use-toast";

export function lazyZodResolver<TIn extends FieldValues, TOut = TIn>(
  load: () => Promise<z.ZodType<TOut, TIn>>,
): Resolver<TIn, unknown, TOut> {
  let ready: Promise<Resolver<TIn, unknown, TOut>> | null = null;
  return async (values, context, options) => {
    ready ??= load().then((schema) => zodResolver(schema) as unknown as Resolver<TIn, unknown, TOut>);
    let resolve: Resolver<TIn, unknown, TOut>;
    try {
      resolve = await ready;
    } catch {
      ready = null; // let the next submit try the download again
      const message = "This form's checks did not load. Check your connection and try again.";
      toast({ variant: "destructive", title: "Could not check the form", description: message });
      return { values: {}, errors: { root: { type: "load", message } } } as ResolverResult<TIn, TOut>;
    }
    return resolve(values, context, options);
  };
}
