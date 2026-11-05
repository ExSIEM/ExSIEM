// DEV ONLY. This module statically imports vite + vite.config (devDependencies).
// server/index.ts loads it with a dynamic import inside the development branch;
// production static serving and log() live in server/staticServe.ts so that
// dist/index.js has no top-level import a `npm ci --production` image lacks.
import { type Express } from "express";
import fs from "fs";
import path from "path";
import { createServer as createViteServer, createLogger, type Logger } from "vite";
import { type Server } from "http";
import viteConfig from "../vite.config";
import { nanoid } from "nanoid";
import { log } from "./staticServe";
export { log, serveStatic } from "./staticServe";

const viteLogger = createLogger();

/**
 * Vite's logger, with errors made fatal only while the dev server is starting.
 *
 * Vite reports request-level problems through logger.error too — most notably a
 * request for a file outside the allow-list (`GET /@fs/etc/passwd` answers 403
 * and logs "The request url ... is outside of Vite serving allow list"), but also
 * transform errors in a file being edited. The template this came from exited
 * the process on every logger.error, so one unauthenticated request could stop
 * a dev / from-source instance. Once startup has completed, an error is logged
 * and the request has already been answered by Vite; only an error during
 * startup still exits, because then there is no working dev server to keep.
 */
export function createDevServerLogger(
  base: Logger = viteLogger,
  exit: (code: number) => void = (code) => process.exit(code),
): { logger: Logger; markStarted: () => void } {
  let started = false;
  const logger: Logger = {
    ...base,
    error: (msg, options) => {
      base.error(msg, options);
      if (!started) exit(1);
    },
  };
  return { logger, markStarted: () => { started = true; } };
}

export async function setupVite(app: Express, server: Server) {
  const serverOptions = {
    middlewareMode: true,
    hmr: { server },
    allowedHosts: true as const,
  };

  const devLogger = createDevServerLogger();
  const vite = await createViteServer({
    ...viteConfig,
    configFile: false,
    customLogger: devLogger.logger,
    server: serverOptions,
    appType: "custom",
  });
  devLogger.markStarted();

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
