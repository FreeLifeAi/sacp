#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Zero-dependency local HTTP server for Surface 2 (`verifier.html`) on 127.0.0.1:8792

import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const VERIFIER_HTML_PATH = resolve(__dirname, "verifier.html");

export async function startOpenVerifierServer({
  port = Number(process.env.PORT || 8792),
  host = "127.0.0.1"
} = {}) {
  const srv = createServer((req, res) => {
    const clean = (req.url || "/").split("?")[0];
    if (clean === "/" || clean === "/verifier.html") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      res.end(readFileSync(VERIFIER_HTML_PATH));
      return;
    }
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not found");
  });
  await new Promise(r => srv.listen(port, host, r));
  const actualPort = srv.address().port;
  return {
    server: srv,
    port: actualPort,
    url: `http://${host}:${actualPort}/verifier.html`,
    async close() {
      await new Promise(r => srv.close(r));
    }
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const s = await startOpenVerifierServer();
  console.log(`[SACP Open Verifier - Apache-2.0] Listening on ${s.url}`);
  process.on("SIGINT", async () => { await s.close(); process.exit(0); });
  process.on("SIGTERM", async () => { await s.close(); process.exit(0); });
}
