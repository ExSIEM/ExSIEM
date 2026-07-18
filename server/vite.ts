import express, { type Express } from "express";
import fs from "fs";
import path from "path";
import { createServer as createViteServer, createLogger } from "vite";
import { type Server } from "http";
import viteConfig from "../vite.config";
import { nanoid } from "nanoid";

const viteLogger = createLogger();

export function log(message: string, source = "express") {
  const formattedTime = new Date().toLocaleTimeString("en-US", {
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
  });

  console.log(`${formattedTime} [${source}] ${message}`);
}

export async function setupVite(app: Express, server: Server) {
  const serverOptions = {
    middlewareMode: true,
    hmr: { server },
    allowedHosts: true as const,
  };

  const vite = await createViteServer({
    ...viteConfig,
    configFile: false,
    customLogger: {
      ...viteLogger,
      error: (msg, options) => {
        viteLogger.error(msg, options);
        process.exit(1);
      },
    },
    server: serverOptions,
    appType: "custom",
  });

  app.use(vite.middlewares);
  // Return JSON 404 for unmatched API routes instead of serving SPA HTML
  app.use("/api/*", (_req, res) => {
    res.status(404).json({ error: "API endpoint not found" });
  });
  app.use("*", async (req, res, next) => {
    const url = req.originalUrl;

    try {
      const clientTemplate = path.resolve(
        import.meta.dirname,
        "..",
        "client",
        "index.html",
      );

      // always reload the index.html file from disk incase it changes
      let template = await fs.promises.readFile(clientTemplate, "utf-8");
      template = template.replace(
        `src="/src/main.tsx"`,
        `src="/src/main.tsx?v=${nanoid()}"`,
      );
      const page = await vite.transformIndexHtml(url, template);
      res.status(200).set({ "Content-Type": "text/html" }).end(page);
    } catch (e) {
      vite.ssrFixStacktrace(e as Error);
      next(e);
    }
  });
}

export function serveStatic(app: Express) {
  const distPath = path.resolve(import.meta.dirname, "public");

  if (!fs.existsSync(distPath)) {
    throw new Error(
      `Could not find the build directory: ${distPath}, make sure to build the client first`,
    );
  }

  app.use((req, res, next) => {
    const ae = Array.isArray(req.headers["accept-encoding"]) ? req.headers["accept-encoding"].join(",") : (req.headers["accept-encoding"] || "");
    if (/\bgzip\b/.test(ae)) {
      const gzPath = path.resolve(distPath, (req.path as string).replace(/^\//, "") + ".gz");
      // Containment guard: a raw client can send literal `../` segments in the
      // path, and path.resolve would let gzPath escape distPath. express.static
      // blocks the actual read, but the fs.existsSync below is otherwise a
      // file-existence oracle for arbitrary `*.gz` paths — keep it inside dist.
      const contained = gzPath === distPath || gzPath.startsWith(distPath + path.sep);
      if (contained && fs.existsSync(gzPath)) {
        // v12 QA bug: when we rewrite req.url to *.gz, express.static derives
        // the Content-Type from the new extension and emits
        // `Content-Type: application/gzip`. Browsers refuse to execute JS
        // delivered with that MIME type — the React bundle never mounts and
        // the UI is a blank page. Set Content-Type from the ORIGINAL request
        // extension before delegating, and tell the browser the body is
        // gzip-encoded via Content-Encoding.
        const ext = path.extname(req.path as string).toLowerCase();
        const mimeByExt: Record<string, string> = {
          ".js":    "application/javascript; charset=utf-8",
          ".mjs":   "application/javascript; charset=utf-8",
          ".css":   "text/css; charset=utf-8",
          ".html":  "text/html; charset=utf-8",
          ".json":  "application/json; charset=utf-8",
          ".svg":   "image/svg+xml",
          ".woff":  "font/woff",
          ".woff2": "font/woff2",
          ".map":   "application/json; charset=utf-8",
        };
        const mime = mimeByExt[ext];
        if (mime) res.set("Content-Type", mime);
        res.set("Content-Encoding", "gzip");
        res.set("Vary", "Accept-Encoding");
        req.url = req.path + ".gz";
      }
    }
    next();
  });
  app.use(express.static(distPath, {
    maxAge: "1y",
    immutable: true,
    etag: true,
    // F-004: content-hashed bundles are safe to cache immutably for a year, but the
    // SPA entry document (index.html) must NOT be — its filename is stable while its
    // contents change every deploy, so a 1-year immutable index.html pins browsers to
    // stale HTML that references removed hashed bundles (blank page / stale UI until
    // cache eviction). express.static applies maxAge to EVERY file including index.html,
    // and it wins for GET / and GET /index.html before the no-cache SPA fallback below
    // can run. Override just the entry document to always revalidate.
    setHeaders: (res, filePath) => {
      if (filePath.endsWith("index.html")) {
        res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
      }
    },
  }));

  // Return JSON 404 for unmatched API routes instead of serving SPA HTML
  app.use("/api/*", (_req, res) => {
    res.status(404).json({ error: "API endpoint not found" });
  });

  // fall through to index.html if the file doesn't exist
  app.use("*", (_req, res) => {
    res.set("Cache-Control", "no-cache, no-store, must-revalidate");
    res.sendFile(path.resolve(distPath, "index.html"));
  });
}
