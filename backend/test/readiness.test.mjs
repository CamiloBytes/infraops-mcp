import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { after, before, test } from "node:test";
import session from "express-session";

Object.assign(process.env, {
  NODE_ENV: "test",
  LOCAL_AUTH_ENABLED: "true",
  PUBLIC_URL: "http://localhost:5173",
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
});

let server;
let postgresAvailable = true;
before(async () => {
  const { createApp } = await import("../dist/app.js");
  const app = createApp({
    repository: {},
    registry: { ssh: {}, winrm: {} },
    sessionStore: new session.MemoryStore(),
    readinessCheck: async () => {
      if (!postgresAvailable) throw new Error("detalle privado de PostgreSQL");
    },
  });
  server = createServer(app).listen(0, "127.0.0.1");
  await once(server, "listening");
});

after(async () => {
  if (server) await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
});

test("readyz informa disponibilidad PostgreSQL de forma segura y conserva healthz", async () => {
  const origin = `http://127.0.0.1:${server.address().port}`;
  const ready = await fetch(`${origin}/readyz`);
  assert.equal(ready.status, 200);
  assert.deepEqual(await ready.json(), { status: "ready" });
  assert.equal(ready.headers.get("cache-control"), "no-store");

  postgresAvailable = false;
  const unavailable = await fetch(`${origin}/readyz`);
  const unavailableBody = await unavailable.text();
  assert.equal(unavailable.status, 503);
  assert.deepEqual(JSON.parse(unavailableBody), { status: "not_ready" });
  assert.doesNotMatch(unavailableBody, /detalle privado|PostgreSQL/);

  const health = await fetch(`${origin}/healthz`);
  assert.equal(health.status, 200);
  assert.deepEqual(await health.json(), { status: "ok" });
});
