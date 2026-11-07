// ExSIEM — test double for macOS `plutil`, used by
// tests/agents-installed-agents-adopt-the-bootstrap-on-every-platform.test.ts.
//
//   plutil -lint <file>                    → "<file>: OK", exit 0; else exit 1
//   plutil -convert json -o - <file>       → the plist as JSON on stdout
//
// A strict reader of XML property lists (the format the macOS installer
// writes): the XML declaration, the Apple DOCTYPE, comments, and exactly one
// <plist version="1.0"> holding one value; values are dict (key/value pairs,
// unique keys), array, string, integer, real, true, false, date, data. Any
// stray text or unknown element is an error, as it is to plutil.
// EXSIEM_FAKE_PLUTIL_LINT_FAILS=1 makes -lint fail (a plist launchd would refuse).
"use strict";
const fs = require("fs");

const argv = process.argv.slice(2);
if (process.env.EXSIEM_FAKE_CALLS) fs.appendFileSync(process.env.EXSIEM_FAKE_CALLS, JSON.stringify({ cmd: "plutil", argv }) + "\n");

function unescape(s) {
  return s.replace(/&(lt|gt|amp|quot|apos|#\d+|#x[0-9a-fA-F]+);/g, (_, e) =>
    e === "lt" ? "<" : e === "gt" ? ">" : e === "amp" ? "&" : e === "quot" ? '"' : e === "apos" ? "'"
      : String.fromCodePoint(e[1] === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)));
}

function parsePlist(text) {
  let s = String(text);
  s = s.replace(/^\uFEFF/, "");
  s = s.replace(/^\s*<\?xml[^?]*\?>/, "");
  s = s.replace(/<!--[\s\S]*?-->/g, (c) => { if (c.slice(4, -3).includes("--")) throw new Error("'--' inside a comment"); return ""; });
  s = s.replace(/^\s*<!DOCTYPE plist PUBLIC "-\/\/Apple\/\/DTD PLIST 1\.0\/\/EN" "http:\/\/www\.apple\.com\/DTDs\/PropertyList-1\.0\.dtd">/, "");
  // Tokens: tags and text.
  const toks = [];
  const re = /<(\/?)([A-Za-z]+)((?:\s+[A-Za-z]+="[^"]*")*)\s*(\/?)>|([^<]+)/g;
  let m; let last = 0;
  while ((m = re.exec(s))) {
    if (m.index !== last) throw new Error(`unparseable at offset ${last}`);
    last = re.lastIndex;
    if (m[5] !== undefined) { if (m[5].trim()) toks.push({ text: m[5] }); else toks.push({ ws: m[5] }); continue; }
    toks.push({ close: !!m[1], name: m[2], attrs: m[3], self: !!m[4] });
  }
  if (last !== s.length) throw new Error(`unparseable at offset ${last}`);
  let i = 0;
  const skipWs = () => { while (i < toks.length && toks[i].ws !== undefined) i++; };
  const expectClose = (name) => { skipWs(); const t = toks[i++]; if (!t || !t.close || t.name !== name) throw new Error(`expected </${name}>`); };
  const textOf = (name) => {
    let v = "";
    while (i < toks.length && (toks[i].text !== undefined || toks[i].ws !== undefined)) { v += toks[i].text !== undefined ? toks[i].text : toks[i].ws; i++; }
    const t = toks[i++]; if (!t || !t.close || t.name !== name) throw new Error(`expected </${name}>`);
    return unescape(v);
  };
  function value() {
    skipWs();
    const t = toks[i++];
    if (!t || t.close || t.text !== undefined) throw new Error("expected a value");
    switch (t.name) {
      case "true": case "false":
        if (!t.self) expectClose(t.name);
        return t.name === "true";
      case "string": return t.self ? "" : textOf("string");
      case "integer": { const v = textOf("integer").trim(); if (!/^[-+]?\d+$/.test(v)) throw new Error("bad integer"); return Number(v); }
      case "real": { const v = textOf("real").trim(); if (isNaN(Number(v))) throw new Error("bad real"); return Number(v); }
      case "date": return textOf("date").trim();
      case "data": return textOf("data").replace(/\s+/g, "");
      case "array": {
        const out = [];
        if (t.self) return out;
        for (;;) { skipWs(); if (toks[i] && toks[i].close && toks[i].name === "array") { i++; return out; } out.push(value()); }
      }
      case "dict": {
        const out = {};
        if (t.self) return out;
        for (;;) {
          skipWs();
          const k = toks[i++];
          if (k && k.close && k.name === "dict") return out;
          if (!k || k.close || k.name !== "key" || k.self) throw new Error("expected <key>");
          const key = textOf("key");
          if (Object.prototype.hasOwnProperty.call(out, key)) throw new Error(`duplicate key ${key}`);
          out[key] = value();
        }
      }
      default: throw new Error(`unknown element <${t.name}>`);
    }
  }
  skipWs();
  const root = toks[i++];
  if (!root || root.name !== "plist" || root.close || root.self || !/version="1\.0"/.test(root.attrs || "")) throw new Error("expected <plist version=\"1.0\">");
  const v = value();
  expectClose("plist");
  skipWs();
  if (i !== toks.length) throw new Error("content after </plist>");
  return v;
}

const file = argv[argv.length - 1];
let parsed;
try { parsed = parsePlist(fs.readFileSync(file, "utf8")); }
catch (e) { process.stderr.write(`${file}: ${e.message}\n`); process.exit(1); }
if (argv[0] === "-lint") {
  if (process.env.EXSIEM_FAKE_PLUTIL_LINT_FAILS === "1") { process.stderr.write(`${file}: (fake) refused\n`); process.exit(1); }
  process.stdout.write(`${file}: OK\n`);
  process.exit(0);
}
if (argv[0] === "-convert" && argv[1] === "json" && argv[2] === "-o" && argv[3] === "-") {
  process.stdout.write(JSON.stringify(parsed));
  process.exit(0);
}
process.stderr.write(`fake plutil: unsupported ${argv.join(" ")}\n`);
process.exit(2);
