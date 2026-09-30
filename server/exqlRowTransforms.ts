// Single-field row transforms shared by ExQL's applyPostProcessing (exqlEngine.ts)
// pre-stats pre-apply step and their normal post-stats position, so the two
// call sites can't drift apart (EXQL-004). Pure array->array functions, kept
// off exqlEngine.ts for the module-size ratchet.

export const applyUrldecode = (rows: any[], field: string, asName: string) => rows.map(r => {
  try { return { ...r, [asName]: decodeURIComponent(String(r[field] ?? "").replace(/\+/g, " ")) }; }
  catch { return { ...r, [asName]: r[field] }; }
});

export const applyBase64decode = (rows: any[], field: string, asName: string) => rows.map(r => {
  try { return { ...r, [asName]: Buffer.from(String(r[field] ?? ""), "base64").toString("utf8") }; }
  catch { return { ...r, [asName]: null }; }
});

export const applyLen = (rows: any[], field: string, asName: string) =>
  rows.map(r => ({ ...r, [asName]: String(r[field] ?? "").length }));

export const applySplit = (rows: any[], field: string, delim: string, asName: string, maxRows: number) => rows.map(r => {
  const val = String(r[field] ?? "");
  return { ...r, [asName]: val.split(delim).slice(0, maxRows).map((s: string) => s.trim()) };
});

export const applyCoalesce = (rows: any[], fields: string[], asName: string) => rows.map(r => {
  const val = fields.reduce((found: any, f: string) => {
    if (found !== null && found !== undefined && found !== "") return found;
    const v = r[f];
    return (v !== null && v !== undefined && v !== "") ? v : null;
  }, null);
  return { ...r, [asName]: val };
});

export const applyConcatv = (rows: any[], fields: string[], asName: string, sep: string) => rows.map(r => {
  const parts = fields.map((f: string) => r[f] ?? "").join(sep);
  return { ...r, [asName]: parts };
});

export const applyReplace = (rows: any[], field: string, re: RegExp, replacement: string, targetField: string) => rows.map(r => {
  const val = String(r[field] ?? "");
  return { ...r, [targetField]: val.replace(re, replacement ?? "") };
});
