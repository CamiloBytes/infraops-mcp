import assert from "node:assert/strict";
import { createServer as createHttpServer } from "node:http";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { createServer as createViteServer } from "vite";

test("el proxy de desarrollo reenvía API, autenticación, MCP, GraphQL, liveness y readiness", async () => {
  const previousBackend = process.env.INFRAOPS_BACKEND_URL;
  const upstream = createHttpServer((request, response) => {
    response.writeHead(200, { "content-type": "text/plain" });
    response.end(request.url);
  });
  upstream.listen(0, "127.0.0.1");
  await new Promise((resolve, reject) => {
    upstream.once("listening", resolve);
    upstream.once("error", reject);
  });

  const address = upstream.address();
  process.env.INFRAOPS_BACKEND_URL = `http://127.0.0.1:${address.port}`;
  const reservation = createHttpServer().listen(0, "127.0.0.1");
  await once(reservation, "listening");
  const { port } = reservation.address();
  await new Promise((resolve) => reservation.close(resolve));
  const vite = await createViteServer({
    configFile: fileURLToPath(new URL("../vite.config.ts", import.meta.url)),
    logLevel: "silent",
    server: { host: "127.0.0.1", port },
  });

  try {
    await vite.listen();
    const frontendAddress = vite.httpServer.address();
    for (const path of ["/api/auth/providers", "/auth/oidc", "/mcp", "/graphql", "/healthz", "/readyz"]) {
      const response = await fetch(`http://127.0.0.1:${frontendAddress.port}${path}`);
      assert.equal(response.status, 200, path);
      assert.equal(await response.text(), path);
    }
  } finally {
    await vite.close();
    await new Promise((resolve, reject) => upstream.close((error) => error ? reject(error) : resolve()));
    if (previousBackend === undefined) delete process.env.INFRAOPS_BACKEND_URL;
    else process.env.INFRAOPS_BACKEND_URL = previousBackend;
  }
});
