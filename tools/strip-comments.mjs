/**
 * Remove every comment from a TS/TSX source.
 *
 * DELETED, not blanked. An earlier draft replaced each comment with the same
 * number of spaces so that byte length proved nothing else had been touched.
 * That is unsound for this repo: the suite's own `stripComments()` DELETES
 * comment characters, so a distance-bounded assertion like
 * `/post\("\/api\/tenants"[\s\S]{0,400}isSuperAdmin/` sees the two anchors move
 * closer together at HEAD and not in a blanked tree. Every such assertion then
 * reports as a false finding. Deleting matches what the tests see.
 *
 * Soundness is proved a better way instead: the caller transpiles the file
 * before and after and requires byte-identical output. esbuild drops comments,
 * so identical output means exactly one thing changed — the comments.
 */
const REGEX_OK_WORDS = new Set(["return","typeof","case","in","of","do","else","yield","await","new","delete","void","instanceof","throw"]);
export function strip(src) {
  let out = "", i = 0; const n = src.length;
  let prevSig = "", prevWord = "";
  const regexAllowed = () => prevSig === "" || "=(,:[!&|?{};+-*%<>~^".includes(prevSig) || REGEX_OK_WORDS.has(prevWord);
  while (i < n) {
    const c = src[i], d = src[i + 1];
    if (c === "/" && d === "/") { while (i < n && src[i] !== "\n") i++; continue; }
    // A block comment leaves its NEWLINES behind (so reported line numbers still
    // line up with the file on disk) or, if it had none, a single space. Never
    // nothing: a block comment can be the only thing separating two tokens, and
    // deleting it outright turns `const/* x */a` into `consta`. That bug reached
    // 327 of 650 files before the transpile-equivalence proof rejected them.
    if (c === "/" && d === "*") { const s = i; while (i < n && !(src[i] === "*" && src[i + 1] === "/")) i++;
      i = Math.min(i + 2, n);
      let nl = ""; for (let k = s; k < i; k++) if (src[k] === "\n") nl += "\n";
      out += nl || " "; continue; }
    if (c === '"' || c === "'" || c === "`") { const q = c; out += c; i++;
      while (i < n) { if (src[i] === "\\") { out += src[i] + (src[i + 1] ?? ""); i += 2; continue; }
        if (src[i] === q) { out += q; i++; break; } out += src[i]; i++; }
      prevSig = q; prevWord = ""; continue; }
    if (c === "/" && regexAllowed()) {
      let j = i + 1, cls = false, closed = false;
      while (j < n) { const e = src[j];
        if (e === "\\") { j += 2; continue; }
        if (e === "\n") break;
        if (e === "[") cls = true; else if (e === "]") cls = false;
        else if (e === "/" && !cls) { closed = true; j++; break; }
        j++; }
      if (closed) { while (j < n && /[dgimsuvy]/.test(src[j])) j++;
        out += src.slice(i, j); i = j; prevSig = "/"; prevWord = ""; continue; }
      // not a terminated regex — fall through and emit as an ordinary character
    }
    out += c;
    if (/[A-Za-z0-9_$]/.test(c)) prevWord += c;
    else if (!/\s/.test(c)) { prevSig = c; prevWord = ""; }
    else if (prevWord) { prevSig = prevWord.slice(-1); prevWord = REGEX_OK_WORDS.has(prevWord) ? prevWord : ""; }
    i++;
  }
  return out;
}
