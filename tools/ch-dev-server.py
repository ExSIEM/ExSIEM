#!/usr/bin/env python3
"""ClickHouse-HTTP-compatible dev server backed by chdb (embedded ClickHouse).

Lets ExSIEM's real ClickHouse tier (clickhouseClient.ts → batchLogWriter dual-write,
ExQL long-range fan-out, AI enrichment mutations, retention deletes) run and be
verified in any dev/CI environment WITHOUT a clickhouse-server binary or Docker —
`pip install chdb` is the only dependency. chdb IS ClickHouse (the full engine
compiled as a library), so DDL, MergeTree storage, materialized views, mutations,
TTL and query semantics are the real thing; only the HTTP front door is emulated.

Speaks enough of the ClickHouse HTTP protocol for @clickhouse/client (Node):
  - GET  /ping                          → "Ok.\n"
  - POST /?...&param_x=v (body = SQL)   → query()/command(); {x:Type} placeholders
                                          substituted from param_* URL params
  - POST /?...&query=INSERT...FORMAT JSONEachRow (body = NDJSON, maybe gzip)
  - gzip request bodies (Content-Encoding: gzip) are transparently decompressed

NOT a production server: single embedded session serialized behind a lock, no
auth, no TLS, no async_insert semantics (settings params are accepted and
ignored — inserts are synchronous, which is strictly MORE durable than
async_insert+wait). Throughput through this shim is a floor, not a benchmark.

Usage:
  python3 tools/ch-dev-server.py [--port 8123] [--data DIR]
  # then: CLICKHOUSE_URL=http://localhost:8123 npm run dev
"""

import argparse
import gzip
import json
import re
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

try:
    import chdb.session as chs
except ImportError:
    print("chdb is required: pip install chdb", file=sys.stderr)
    sys.exit(1)

LOCK = threading.Lock()
SESSION = None  # initialized in main()

# {name:Type} placeholders in SQL, substituted from param_<name> URL params.
PLACEHOLDER_RE = re.compile(r"\{(\w+):([A-Za-z0-9()',\s]+)\}")


def quote_string(v: str) -> str:
    return "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"


def substitute_params(sql: str, params: dict) -> str:
    def repl(m):
        name, chtype = m.group(1), m.group(2).strip()
        if name not in params:
            raise ValueError(f"missing query param: {name}")
        raw = params[name]
        base = chtype.split("(")[0]
        if base in ("String", "FixedString", "UUID", "Date", "Date32", "Enum8", "Enum16", "LowCardinality"):
            return quote_string(raw)
        if base == "DateTime64":
            scale = re.search(r"\((\d+)", chtype)
            return f"parseDateTime64BestEffort({quote_string(raw)}, {scale.group(1) if scale else 3})"
        if base == "DateTime":
            return f"parseDateTimeBestEffort({quote_string(raw)})"
        if base in ("UInt8", "UInt16", "UInt32", "UInt64", "Int8", "Int16", "Int32", "Int64",
                    "Float32", "Float64", "Decimal", "Bool"):
            if not re.fullmatch(r"-?\d+(\.\d+)?([eE][+-]?\d+)?|true|false", raw):
                raise ValueError(f"bad numeric param {name}={raw!r}")
            return raw
        if base == "Array":
            # @clickhouse/client encodes arrays as ['a','b'] — element-quote strings.
            inner = raw.strip()
            if not (inner.startswith("[") and inner.endswith("]")):
                raise ValueError(f"bad array param {name}={raw!r}")
            if "String" in chtype:
                try:
                    elems = json.loads(inner.replace("'", '"'))
                except Exception:
                    raise ValueError(f"unparseable array param {name}={raw!r}")
                return "[" + ",".join(quote_string(str(e)) for e in elems) + "]"
            return inner
        raise ValueError(f"unsupported param type {chtype} for {name}")

    return PLACEHOLDER_RE.sub(repl, sql)


def run_query(sql: str):
    """Run one statement. Returns (body_bytes, summary_dict).

    The summary mirrors the real server's X-ClickHouse-Summary header: its
    read_rows is chdb's storage_rows_read() — rows read from storage, which is
    what a bounded count (SETTINGS max_rows_to_read … read_overflow_mode='break')
    compares against its budget to decide whether the scan ran to completion.
    Without it every bounded count would have to call itself a lower bound.
    """
    # @clickhouse/client embeds a FORMAT clause; bare curl/SELECTs may not —
    # give those a default output format (chdb rejects an empty format name).
    fmt = ""
    if (re.match(r"\s*(SELECT|WITH|SHOW|DESCRIBE|DESC|EXISTS)\b", sql, re.I)
            and not re.search(r"\bFORMAT\s+\w+\s*;?\s*$", sql, re.I)):
        fmt = "TabSeparated"
    with LOCK:
        # chdb 4.x raises RuntimeError on SQL errors; has_error()/error_message()
        # are METHODS on the result object (don't truthiness-test the bound method).
        res = SESSION.query(sql, fmt)
        if callable(getattr(res, "has_error", None)) and res.has_error():
            raise RuntimeError(res.error_message())
        summary = {}
        for key, meth in (("read_rows", "storage_rows_read"), ("read_bytes", "storage_bytes_read"),
                          ("written_rows", "rows_written"), ("written_bytes", "bytes_written"),
                          ("result_rows", "rows_read"), ("result_bytes", "bytes_read")):
            f = getattr(res, meth, None)
            try:
                summary[key] = str(int(f())) if callable(f) else "0"
            except Exception:
                summary[key] = "0"
        data = res.data()
        if data is None:  # DDL/commands produce no result data
            return b"", summary
        return (data.encode() if isinstance(data, str) else bytes(data)), summary


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quiet
        pass

    def _read_body(self) -> bytes:
        # @clickhouse/client streams query/insert bodies with
        # Transfer-Encoding: chunked (no Content-Length). BaseHTTPRequestHandler
        # doesn't decode that, and an unread chunked body left on the socket
        # corrupts keep-alive framing for the next request — decode it here.
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            chunks = []
            while True:
                line = self.rfile.readline().strip()
                if b";" in line:
                    line = line.split(b";", 1)[0]
                size = int(line or b"0", 16)
                if size == 0:
                    while True:  # consume optional trailers up to blank line
                        t = self.rfile.readline()
                        if t in (b"\r\n", b"\n", b""):
                            break
                    return b"".join(chunks)
                chunks.append(self.rfile.read(size))
                self.rfile.read(2)  # trailing CRLF after each chunk
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _send(self, code: int, body: bytes, ctype="text/plain; charset=UTF-8", summary=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-ClickHouse-Server-Display-Name", "chdb-dev")
        if summary is not None:
            # Same shape as the real server's header. Sent after the query ran,
            # so it is final — the equivalent of wait_end_of_query=1.
            self.send_header("X-ClickHouse-Summary", json.dumps(summary, separators=(",", ":")))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/ping":
            self._send(200, b"Ok.\n")
        elif path == "/":
            self._send(200, b"Ok.\n")
        else:
            self._send(404, b"Not Found\n")

    def do_POST(self):
        try:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query, keep_blank_values=True)
            body = self._read_body()
            if (self.headers.get("Content-Encoding") or "").lower() == "gzip":
                body = gzip.decompress(body)

            params = {k[6:]: v[0] for k, v in qs.items() if k.startswith("param_")}
            url_query = (qs.get("query") or [None])[0]

            if url_query and re.match(r"\s*INSERT\b", url_query, re.I):
                # insert(): SQL in URL, data rows in body. A real server applies
                # per-request settings from URL params; the one that matters for
                # ExSIEM is date_time_input_format (the client sends best_effort
                # so ISO-8601 'Z' timestamps parse) — inject it as a SETTINGS
                # clause, which in ClickHouse SQL sits BEFORE the FORMAT keyword.
                sql = url_query.rstrip()
                settings = []
                dtif = (qs.get("date_time_input_format") or [None])[0]
                if dtif in ("best_effort", "best_effort_us", "basic"):
                    settings.append(f"date_time_input_format='{dtif}'")
                # insert_deduplication_token: the dual-write's exactly-once
                # retry token. A real server applies it from the URL param; here
                # it must reach the engine the same way or the dedup the client
                # asked for is silently not happening — and a verify tool that
                # inserts twice would "prove" duplicates the engine never makes.
                tok = (qs.get("insert_deduplication_token") or [None])[0]
                if tok:
                    settings.append(f"insert_deduplication_token={quote_string(tok)}")
                if settings:
                    sql = re.sub(r"(\s+FORMAT\s+)", " SETTINGS " + ", ".join(settings) + "\\1",
                                 sql, count=1, flags=re.I)
                data = body.decode("utf-8", "replace").strip()
                full = sql + "\n" + data if data else sql
                _, summary = run_query(full)
                self._send(200, b"", summary=summary)
                return

            sql = (url_query or body.decode("utf-8", "replace")).strip()
            if not sql:
                self._send(400, b"empty query\n")
                return
            if params:
                sql = substitute_params(sql, params)
            out, summary = run_query(sql)
            self._send(200, out, ctype="application/x-ndjson", summary=summary)
        except Exception as e:  # mimic CH error text so the client surfaces it
            msg = f"Code: 1000. DB::Exception: {e} (CHDB_DEV_SHIM)\n".encode()
            try:
                self._send(500, msg)
            except Exception:
                pass


def main():
    global SESSION
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8123)
    ap.add_argument("--data", default="/tmp/chdb-exsiem")
    args = ap.parse_args()

    SESSION = chs.Session(args.data)
    # The @clickhouse/client is configured with database "exsiem"; make sure it
    # exists and is the session default so unqualified table names resolve.
    SESSION.query("CREATE DATABASE IF NOT EXISTS exsiem", "")
    SESSION.query("USE exsiem", "")

    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"chdb dev ClickHouse listening on http://127.0.0.1:{args.port} (data: {args.data})", flush=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
