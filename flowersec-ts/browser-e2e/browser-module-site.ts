import { promises as fs } from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const packageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export type BrowserModuleSite = Readonly<{
  origin: string;
  close: () => Promise<void>;
}>;

export type BrowserModuleSiteOptions = Readonly<{
  port?: number;
  serviceWorkerScript?: string;
}>;

export async function startBrowserModuleSite(input?: number | BrowserModuleSiteOptions): Promise<BrowserModuleSite> {
  const options = typeof input === "number" ? { port: input } : input ?? {};
  const distRoot = path.join(packageRoot, "dist");
  const moduleScopes = ["@noble", "@hpke"];
  const modulesRoot = path.join(packageRoot, "node_modules");
  const server = http.createServer(async (request, response) => {
    try {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      if (url.pathname === "/" || url.pathname === "/child/") {
        response.writeHead(200, {
          "cache-control": "no-store",
          "content-type": "text/html; charset=utf-8",
        });
        response.end(browserPage());
        return;
      }
      if (url.pathname === "/proxy-sw.js" && options.serviceWorkerScript !== undefined) {
        response.writeHead(200, {
          "cache-control": "no-store",
          "content-type": "text/javascript; charset=utf-8",
          "service-worker-allowed": "/",
        });
        response.end(options.serviceWorkerScript);
        return;
      }
      if (url.pathname.startsWith("/dist/")) {
        const relative = decodeURIComponent(url.pathname.slice("/dist/".length));
        const file = path.resolve(distRoot, relative);
        if (!file.startsWith(distRoot + path.sep)) {
          response.writeHead(404).end();
          return;
        }
        const contents = await fs.readFile(file);
        response.writeHead(200, {
          "cache-control": "no-store",
          "content-type": file.endsWith(".json")
            ? "application/json; charset=utf-8"
            : "text/javascript; charset=utf-8",
        });
        response.end(contents);
        return;
      }
      const scope = moduleScopes.find(name => url.pathname.startsWith(`/node_modules/${name}/`));
      if (scope) {
        const root = path.join(modulesRoot, scope);
        const relative = decodeURIComponent(url.pathname.slice(`/node_modules/${scope}/`.length));
        let file = path.resolve(root, relative);
        if (!file.startsWith(root + path.sep)) {
          response.writeHead(404).end();
          return;
        }
        let contents: Buffer;
        try {
          contents = await fs.readFile(file);
        } catch (error) {
          if (path.extname(file) !== "" || !isMissingFileError(error)) throw error;
          file += ".js";
          contents = await fs.readFile(file);
        }
        response.writeHead(200, {
          "cache-control": "no-store",
          "content-type": "text/javascript; charset=utf-8",
        });
        response.end(contents);
        return;
      }
      response.writeHead(404).end();
    } catch {
      response.writeHead(404).end();
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 0, "127.0.0.1", resolve);
  });
  const address = server.address();
  if (address == null || typeof address === "string") {
    server.close();
    throw new Error("browser E2E server did not bind TCP");
  }

  let closePromise: Promise<void> | undefined;
  return {
    origin: `http://127.0.0.1:${address.port}`,
    close: () => {
      closePromise ??= new Promise<void>((resolve, reject) => {
        server.close((error) => error == null ? resolve() : reject(error));
        server.closeAllConnections?.();
      });
      return closePromise;
    },
  };
}

function browserPage(): string {
  return `<!doctype html>
<html>
  <head>
    <meta charset="utf-8">
    <title>Flowersec browser E2E</title>
    <script type="importmap">
      {
        "imports": {
          "@hpke/core": "/node_modules/@hpke/core/esm/mod.js",
          "@hpke/common": "/node_modules/@hpke/common/esm/mod.js",
          "@hpke/dhkem-x25519": "/node_modules/@hpke/dhkem-x25519/esm/mod.js",
          "@noble/ciphers/": "/node_modules/@noble/ciphers/",
          "@noble/curves/": "/node_modules/@noble/curves/",
          "@noble/post-quantum/": "/node_modules/@noble/post-quantum/",
          "@noble/hashes/": "/node_modules/@noble/hashes/"
        }
      }
    </script>
  </head>
  <body></body>
</html>`;
}

function isMissingFileError(error: unknown): error is NodeJS.ErrnoException {
  return error instanceof Error && "code" in error && error.code === "ENOENT";
}
