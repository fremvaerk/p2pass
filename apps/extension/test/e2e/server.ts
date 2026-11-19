// The fixture server of the Playwright tests (its global setup): the pages of `site/` over HTTPS for
// `a.example` and `b.example`, and over HTTP for `h.example`. Chromium maps `*.example` to
// 127.0.0.1 (`playwright.config.ts`); both servers listen only there, on a free port each. The
// certificate is made here with `openssl` for this run only, and its files are removed at once.
//
// A request body (a submitted login form) is read and dropped; no request is logged.
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer as createHttpServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const SITE = fileURLToPath(new URL("./site/", import.meta.url));

/** A self-signed certificate for `a.example` and `b.example`, valid for one day. */
async function makeCertificate(): Promise<{ key: Buffer; cert: Buffer }> {
  const dir = await mkdtemp(join(tmpdir(), "p2pass-e2e-"));
  try {
    const key = join(dir, "key.pem");
    const cert = join(dir, "cert.pem");
    execFileSync(
      "openssl",
      [
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=p2pass e2e",
        "-addext", "subjectAltName=DNS:a.example,DNS:b.example",
      ],
      { stdio: ["ignore", "ignore", "pipe"] },
    );
    return { key: await readFile(key), cert: await readFile(cert) };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

function serve(req: IncomingMessage, res: ServerResponse): void {
  req.resume();
  const name = /^\/([a-z0-9-]+\.html)$/.exec(new URL(req.url ?? "/", "http://site").pathname)?.[1];
  if ((req.method !== "GET" && req.method !== "POST") || name === undefined) {
    res.writeHead(404).end();
    return;
  }
  readFile(join(SITE, name)).then(
    (body) => {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      res.end(body);
    },
    () => res.writeHead(404).end(),
  );
}

function listen(server: Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port));
  });
}

function close(server: Server): Promise<void> {
  return new Promise((resolve) => {
    server.closeAllConnections();
    server.close(() => resolve());
  });
}

/** Starts both servers and gives their ports to the tests (`P2PASS_E2E_HTTPS_PORT`,
 * `P2PASS_E2E_HTTP_PORT`). The returned function stops them. */
export default async function globalSetup(): Promise<() => Promise<void>> {
  const https = createHttpsServer(await makeCertificate(), serve);
  const http = createHttpServer(serve);
  process.env.P2PASS_E2E_HTTPS_PORT = String(await listen(https));
  process.env.P2PASS_E2E_HTTP_PORT = String(await listen(http));
  return async () => {
    await Promise.all([close(https), close(http)]);
  };
}
