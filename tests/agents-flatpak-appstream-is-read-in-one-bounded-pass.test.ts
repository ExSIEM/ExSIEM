/** ExSIEM — release regression test. */
/**
 * A Flatpak's AppStream document is read in one bounded pass, and a malformed
 * one is an unknown version — never a stall, never a thrown RangeError
 * (2.1402.0 audit AGT-02, AGT-03).
 *
 * WHAT WAS WRONG.
 *   AGT-02  appstreamVersion() matched whole components with the lazy regex
 *           /<component\b[^>]*>[\s\S]*?<\/component>/g. On a file of unclosed
 *           "<component>" tags every start re-scanned the rest of the file:
 *           22 KB took 23 ms, 88 KB 518 ms, 176 KB more than 1.8 s — and the
 *           size bound was 4 MiB. Per-user Flatpak installations are read, so
 *           any local user could hold the root agent's event loop.
 *   AGT-03  decodeXml() passed &#999999999; straight to String.fromCodePoint,
 *           which throws RangeError out of the parser.
 *
 * WHAT THIS PINS.
 *   1. The assessor's input (45,000 unclosed components, 495 KB), and every
 *      other 4 MiB shape tried here, finishes inside a child with a hard kill.
 *   2. A character reference to no XML character, or a document over the
 *      component/depth/tag bounds, throws AppStreamError; readFlatpakVersion
 *      reports that app { version: null, complete: false }.
 *   3. The selection rules the existing Flatpak gate pins still hold
 *      (own <id> only, newest release, .desktop legacy id).
 */
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { createRequire } from "module";
import { spawnSync } from "child_process";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(import.meta.url);
const INV = join(ROOT, "agent/exsiem-inventory.js");
const inv = require(INV);

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const T = mkdtempSync(join(tmpdir(), "exsiem-agents-flatpak-"));
const ID = "org.example.App";
const deploy = join(T, "deploy");
const metainfo = join(deploy, `files/share/metainfo/${ID}.metainfo.xml`);
mkdirSync(dirname(metainfo), { recursive: true });

/** readFlatpakVersion over `xml` in a child that is SIGKILLed after `ms`. */
function timed(xml: string, ms: number) {
  writeFileSync(metainfo, xml);
  const code = `const i=require(${JSON.stringify(INV)});const t=Date.now();const r=i.readFlatpakVersion(${JSON.stringify(deploy)},${JSON.stringify(ID)});process.stdout.write(JSON.stringify({r,ms:Date.now()-t}));`;
  const c = spawnSync(process.execPath, ["-e", code], { encoding: "utf8", timeout: ms, killSignal: "SIGKILL" });
  if (c.error || c.status !== 0) return { killed: true, detail: c.error ? c.error.message : `exit ${c.status}: ${c.stderr.slice(0, 200)}` } as any;
  return JSON.parse(c.stdout);
}

try {
  console.log("\n1. AGT-02: hostile documents finish in bounded time");
  // Just under the 4 MiB read bound (APPSTREAM_MAX_BYTES), so the parser — not the size check — meets every byte.
  const MiB4 = 4 * 1024 * 1024 - 64;
  const shapes: Array<[string, string]> = [
    ["the assessor's 45,000 unclosed <component> tags", "<component>".repeat(45000)],
    ["4 MiB of unclosed <component> tags", "<component>".repeat(Math.floor(MiB4 / 11))],
    ["4 MiB of balanced empty elements", "<component><id>x</id>" + "<b></b>".repeat(Math.floor(MiB4 / 7))],
    ["4 MiB of self-closing releases with attributes", `<component><id>${ID}</id>` + '<release version="1" timestamp="1"/>'.repeat(Math.floor(MiB4 / 36))],
    ["4 MiB of '<'", "<".repeat(MiB4)],
    ["4 MiB of complete foreign components", "<components>" + "<component><id>x</id></component>".repeat(Math.floor(MiB4 / 33))],
  ];
  for (const [name, xml] of shapes) {
    ok(Buffer.byteLength(xml) < 4 * 1024 * 1024, `${name}: inside the read bound (${Buffer.byteLength(xml)} bytes)`);
    const out = timed(xml, 3000);
    ok(!out.killed, `${name}: finishes (${out.killed ? out.detail : `${out.ms} ms`})`);
    if (!out.killed) ok(out.r.version === null, `${name}: no version invented`);
  }
  {
    const out = timed("<component>".repeat(45000), 3000);
    ok(!out.killed && out.r.complete === false, "a document past the bounds makes the list partial (complete:false), not silently empty");
  }

  console.log("\n2. AGT-03: a character reference to no character is a parse failure, not a RangeError");
  {
    const bad = `<component><id>${ID}</id><releases><release version="&#999999999;" timestamp="1"/></releases></component>`;
    let thrown: any = null;
    try { inv.appstreamVersion(bad, ID); } catch (e) { thrown = e; }
    ok(thrown && thrown instanceof inv.AppStreamError, `appstreamVersion throws AppStreamError (got ${thrown ? thrown.constructor.name : "nothing"})`);
    for (const ref of ["&#0;", "&#xD800;", "&#x110000;", "&#xFFFE;"]) {
      let t: any = null;
      try { inv.appstreamVersion(`<component><id>${ID}</id><release version="${ref}" timestamp="1"/></component>`, ID); } catch (e) { t = e; }
      ok(t instanceof inv.AppStreamError, `${ref} is refused`);
    }
    writeFileSync(metainfo, bad);
    let r: any;
    let threw = false;
    try { r = inv.readFlatpakVersion(deploy, ID); } catch { threw = true; }
    ok(!threw && r.version === null && r.complete === false, `readFlatpakVersion reports { version: null, complete: false } (got ${JSON.stringify(r)})`);
    ok(inv.appstreamVersion(`<component><id>${ID}</id><release version="2&#46;0&#x2e;1" timestamp="1"/></component>`, ID) === "2.0.1", "legal references still decode");
  }

  console.log("\n3. the selection rules are unchanged");
  {
    const doc = `<?xml version="1.0"?><!-- c --><components>
      <component><id>other</id><release version="9" timestamp="99"/></component>
      <component type="desktop-application">
        <provides><id>${ID}</id></provides><requires><id>x</id></requires>
        <id>${ID}</id>
        <releases><release version="1.0" timestamp="100"/><release version="1.2" date="2024-01-01"/><release version="0.9" timestamp="50"/><release timestamp="9999999999"/></releases>
      </component></components>`;
    ok(inv.appstreamVersion(doc, ID) === "1.2", "own <id>, newest timestamp/date, a release without a version is not chosen");
    ok(inv.appstreamVersion(`<component><provides><id>${ID}</id></provides><id>z</id><release version="5" timestamp="1"/></component>`, ID) === null, "an <id> inside <provides> is not the component's");
    ok(inv.appstreamVersion(`<component><id>${ID}.desktop</id><release version='3.1' timestamp='7'/></component>`, ID) === "3.1", "the legacy <id>.desktop form and single-quoted attributes");
    ok(inv.appstreamVersion(`<component><id><![CDATA[${ID}]]></id><release version="4" timestamp="1"/></component>`, ID) === "4", "a CDATA id");
    ok(inv.appstreamVersion(`<component><id>${ID}</id><release version="1" timestamp="1"/>`, ID) === null, "a component never closed names no version");
  }

  console.log("\n4. the old backtracking matcher is gone");
  {
    const src = readFileSync(INV, "utf8");
    ok(!/<component\\b\[\^>\]\*>\[\\s\\S\]\*\?<\\\/component>/.test(src), "no lazy whole-component regex in exsiem-inventory.js");
  }
} finally {
  rmSync(T, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
