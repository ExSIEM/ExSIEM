export function isUnauthorizedError(error: Error): boolean {
  // Match a 401 by its status-code prefix (apiRequest throws "401: ...") or by
  // the friendly session-expired message (apiJson surfaces the human text). The
  // old check required the literal word "Unauthorized", which the friendlier
  // error messages no longer contain.
  const m = error?.message ?? "";
  return /^401\b/.test(m) || /session has expired/i.test(m);
}