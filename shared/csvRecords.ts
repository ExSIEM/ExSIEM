/**
 * RFC 4180 CSV record parsing — one implementation, for every importer.
 *
 * Every CSV importer in this repository used to do the same thing:
 *
 *     const lines = csvContent.split('\n');      // ← splits INSIDE quoted cells
 *     for (const line of lines) parseCsvLine(line);
 *
 * A quoted cell may legally contain a newline. Splitting first hands the
 * quote-aware cell parser half a record, so ONE logical row becomes two
 * fragments: the first can carry enough fields to pass schema validation and be
 * written, while the second is reported as an unrelated invalid row. The
 * operator sees "1 imported, 1 error" for a file containing one correct record,
 * and a truncated row is now in their inventory (v80 CODE-REVIEW-001).
 *
 * Splitting on newlines can never be made correct, because whether a newline
 * ends a record is not knowable without tracking quote state across the whole
 * document. So records are scanned character by character and the line splitting
 * is gone.
 *
 * Also handled, because the old per-line parser got them wrong or not at all:
 *   - CRLF, LF and a mixture of both, including inside a quoted cell;
 *   - escaped quotes (`""` → a single `"`);
 *   - a UTF-8 BOM on the first field name;
 *   - an unmatched opening quote, which is now a NAMED ERROR rather than a
 *     silent slurp of the rest of the file into one field.
 *
 * Field values are trimmed and blank records skipped, matching what the
 * importers did before, so this is a drop-in replacement for their loops.
 */

export interface CsvParseResult {
  /** Logical records, each already split into trimmed fields. */
  records: string[][];
  /**
   * Set when the document could not be parsed as CSV at all — currently only an
   * unmatched opening quote. `records` is empty when this is set: a file we
   * cannot parse must import nothing, not a prefix of itself.
   */
  error?: string;
}

/**
 * Parse a whole CSV document into logical records.
 *
 * Never throws: a malformed document returns `{ records: [], error }` so a route
 * can answer 400 with a message instead of a stack trace.
 */
export function parseCsvRecords(text: string): CsvParseResult {
  if (typeof text !== "string" || text.length === 0) return { records: [] };

  // A BOM would otherwise ride along on the first header name and stop it
  // matching "name" — a failure that reads as "your CSV has the wrong columns".
  const src = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;

  const records: string[][] = [];
  let record: string[] = [];
  let field = "";
  let inQuotes = false;
  let quoteOpenedAt = -1;

  const endField = () => { record.push(field.trim()); field = ""; };
  const endRecord = () => {
    endField();
    // Skip records that are entirely empty — a trailing newline, or a blank line
    // between rows, is not a record. Matches the old `.filter(l => l.trim())`.
    if (!(record.length === 1 && record[0] === "")) records.push(record);
    record = [];
  };

  for (let i = 0; i < src.length; i++) {
    const ch = src[i];

    if (inQuotes) {
      if (ch === '"') {
        if (src[i + 1] === '"') { field += '"'; i++; }   // escaped quote
        else inQuotes = false;                            // closing quote
      } else {
        field += ch;                                      // includes newlines
      }
      continue;
    }

    if (ch === '"') { inQuotes = true; quoteOpenedAt = i; continue; }
    if (ch === ",") { endField(); continue; }
    if (ch === "\r") {                                    // CRLF or a bare CR
      if (src[i + 1] === "\n") i++;
      endRecord();
      continue;
    }
    if (ch === "\n") { endRecord(); continue; }
    field += ch;
  }

  if (inQuotes) {
    // Report WHERE it opened; "unmatched quote" alone is unactionable in a file
    // with thousands of rows.
    const line = src.slice(0, quoteOpenedAt).split(/\r\n|\r|\n/).length;
    return {
      records: [],
      error: `Unmatched opening quote (starting on line ${line}) — the file could not be parsed as CSV, so nothing was imported`,
    };
  }

  // Final record, when the file does not end with a newline.
  if (field !== "" || record.length > 0) endRecord();

  return { records };
}

/**
 * Parse a document into a header row plus data records, which is what every
 * importer actually wants.
 *
 * `lineOf(index)` is deliberately part of the contract: an importer must be able
 * to tell the operator which RECORD failed, and after this change a record's
 * number is no longer its line number.
 */
export function parseCsvTable(text: string): {
  headers: string[];
  rows: string[][];
  /** Human-facing label for data row `i` (0-based), e.g. "Row 2". */
  labelOf: (i: number) => string;
  error?: string;
} {
  const { records, error } = parseCsvRecords(text);
  if (error) return { headers: [], rows: [], labelOf: (i) => `Row ${i + 2}`, error };
  if (records.length < 2) {
    return {
      headers: records[0] ?? [],
      rows: [],
      labelOf: (i) => `Row ${i + 2}`,
      error: "CSV file must contain at least a header row and one data row",
    };
  }
  return {
    headers: records[0],
    rows: records.slice(1),
    // +2: one for the header record, one to count from 1.
    labelOf: (i) => `Row ${i + 2}`,
  };
}
