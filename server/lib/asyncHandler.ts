/**
 * Wrap an async Express handler so a rejection reaches the error middleware.
 *
 * Express 4 does not await a handler's promise. An `await` that throws outside
 * a try leaves the request open until the client gives up, logs nothing an
 * operator can find, and surfaces as an unhandled rejection at process level or
 * nowhere at all. `@typescript-eslint/no-misused-promises` names every
 * registration that could do this — around 1,950 of them — but it cannot tell a
 * handler that wraps its body in a try from one that does not, so the count
 * alone says nothing about which requests can hang.
 *
 * tests/async-handlers-answer-on-throw.test.ts is what actually decides that:
 * it walks the AST of every route registration under server/ and names the
 * bodies that can reject. This helper is the fix that walk asks for, and it
 * turns the lint finding into a real guarantee at the same time — the handler
 * passed in may reject as much as it likes, because the wrapper catches and
 * hands the error to next(), and server/index.ts's error middleware logs it
 * with redaction and answers the request.
 *
 * `void` on the promise is deliberate and required: .catch(next) returns a
 * promise nobody holds, which is precisely what no-floating-promises exists to
 * flag, and the operator is the proof that dropping it is the intent.
 *
 * #StumpIndustriesLLC;)
 */
import type { NextFunction, RequestHandler, Response } from "express";

/**
 * Handlers in this codebase type `req` as `any` (the request carries
 * server-stamped fields — tenantId, user, isSuperAdmin — that the Express types
 * do not know about), so the parameter is permissive here rather than forcing a
 * cast at every call site. The return type is `unknown` so a synchronous
 * handler wraps just as well as an async one.
 */
export type WrappableHandler = (req: any, res: Response, next: NextFunction) => unknown;

export function asyncHandler(fn: WrappableHandler): RequestHandler {
  return (req, res, next) => {
    // The try is not decoration. Promise.resolve(fn(...)) evaluates fn EAGERLY,
    // so a handler that throws before it returns a promise — a synchronous
    // guard, a destructure of an absent body, anything above the first await in
    // a non-async function — throws straight out of this wrapper and never
    // reaches .catch(). tests/async-handler-wrapper.test.ts caught exactly that
    // in the first version of this file. Express 4 does happen to catch a
    // synchronous throw from a handler, so the old shape was not a live bug;
    // but a wrapper whose guarantee holds for some throws and not others is one
    // refactor away from being a lie, and the reader cannot see which is which.
    try {
      void Promise.resolve(fn(req, res, next)).catch(next);
    } catch (err) {
      next(err);
    }
  };
}
