/**
 * An oversized CAPPED collection fails before its elements are parsed
 * (GHSA-mrhx-c7xc-m3w5, zod < 4.6.6).
 *
 * THE DEFECT, AS IT APPLIES HERE. zod 3's ZodArray checks `.max()`/`.length()`,
 * records the failure, marks the result dirty — and then parses EVERY element
 * anyway, one issue object per failing element, with no cap. So a cap written to
 * bound work does not bound it. Measured on zod 3.25.76 (Node 22, one parse):
 *
 *   z.array(z.string().max(253)).max(10000)   1 MB body   524,288 issues   129 MB   0.95 s
 *     (shared/schema.ts dnsBlocklist)          10 MB body  5.2 M issues     1.29 GB  12.6 s
 *   z.array(<3-field object>).max(20)         10 MB body  10.5 M issues    1.71 GB  29.7 s
 *
 * all of it synchronous: the event loop serves nothing else meanwhile. 10 MB is
 * the body limit on /api/agents, /api/logs, /api/soar and the other ingest
 * prefixes (server/index.ts BODY_LIMIT_PREFIXES); 1 MB everywhere else.
 *
 * WHY NOT UPGRADE. The fix exists only in zod 4 (4.6.6, `capSize` in
 * v4/core/schemas). There is no patched 3.x, and the `zod/v3` that zod 4 ships is
 * the same unfixed ZodArray — importing it would quiet the scanner and change
 * nothing. zod 4 is a major with real cost here (170 type errors across 29 files
 * on a trial install, the ZodError `.errors` contract every 400 response uses, 17
 * one-argument z.record() calls, every react-hook-form resolver in the client),
 * so it is its own change. Until then the advisory is a recorded, expiring
 * exception in security/advisory-exceptions.json, and this is its mitigation.
 *
 * WHAT THIS DOES. The 4.6.6 rule, applied to zod 3: when an array is longer than
 * its `.max()` or `.length()`, or a set larger than its `.max()`, the size issue
 * zod 3 already raises is raised and the parse STOPS there — no element is
 * visited. The issue is the same object zod 3 would have produced first (code
 * `too_big`, same `maximum`, `type`, `exact`, and the schema's own message).
 * What changes is only what follows it: no per-element issues behind a size
 * failure, and refinements on an oversized collection do not run. An array
 * within its cap, an uncapped array, `.min()` and every element check behave
 * exactly as before.
 *
 * WHAT THIS DOES NOT DO. An UNCAPPED array is still parsed element by element,
 * in zod 3 and in zod 4.6.7 alike (4.6.7 measured 1.53 GB / 15.9 s on the same
 * 10 MB uncapped body). That cost is bounded only by the body limit, and it is
 * not what this advisory or its fix covers.
 *
 * Server-only: imported for its side effect by server/index.ts. Patching the
 * prototype covers every ZodArray/ZodSet in the process, including schemas built
 * before this ran and those drizzle-zod builds. On zod 4 there is no `_parse` to
 * wrap; nothing is patched and `ZOD_COLLECTION_CAP.installed` is false, which
 * tests/zod-capped-collections-stop-at-the-cap.test.ts turns into a failure that
 * says to delete this file and the exception with it.
 */
import { INVALID, ZodArray, ZodIssueCode, ZodSet, addIssueToContext } from "zod";

const INSTALLED = Symbol.for("exsiem.zodCollectionCap");

function install(): { installed: boolean; reason: string } {
  const arrayProto = ZodArray.prototype as any;
  const setProto = ZodSet.prototype as any;
  if (typeof arrayProto?._parse !== "function" || typeof setProto?._parse !== "function") {
    return { installed: false, reason: "this zod has no ZodArray/ZodSet _parse to wrap (zod 4 fixes capped collections itself from 4.6.6)" };
  }
  if (arrayProto[INSTALLED] && setProto[INSTALLED]) return { installed: true, reason: "already installed" };

  const parseArray = arrayProto._parse;
  arrayProto._parse = function cappedArrayParse(this: any, input: any) {
    const data = input?.data;
    if (Array.isArray(data)) {
      const def = this._def;
      // zod 3 checks exactLength before maxLength; report the first that fails.
      if (def.exactLength != null && data.length > def.exactLength.value) {
        const { ctx } = this._processInputParams(input);
        addIssueToContext(ctx, {
          code: ZodIssueCode.too_big, maximum: def.exactLength.value, type: "array",
          inclusive: true, exact: true, message: def.exactLength.message,
        });
        return INVALID;
      }
      if (def.maxLength != null && data.length > def.maxLength.value) {
        const { ctx } = this._processInputParams(input);
        addIssueToContext(ctx, {
          code: ZodIssueCode.too_big, maximum: def.maxLength.value, type: "array",
          inclusive: true, exact: false, message: def.maxLength.message,
        });
        return INVALID;
      }
    }
    return parseArray.call(this, input);
  };
  arrayProto[INSTALLED] = true;

  const parseSet = setProto._parse;
  setProto._parse = function cappedSetParse(this: any, input: any) {
    const data = input?.data;
    const def = this._def;
    if (data instanceof Set && def.maxSize != null && data.size > def.maxSize.value) {
      const { ctx } = this._processInputParams(input);
      addIssueToContext(ctx, {
        code: ZodIssueCode.too_big, maximum: def.maxSize.value, type: "set",
        inclusive: true, exact: false, message: def.maxSize.message,
      });
      return INVALID;
    }
    return parseSet.call(this, input);
  };
  setProto[INSTALLED] = true;

  return { installed: true, reason: "ZodArray and ZodSet stop at their cap" };
}

export const ZOD_COLLECTION_CAP: Readonly<{ installed: boolean; reason: string }> = Object.freeze(install());
