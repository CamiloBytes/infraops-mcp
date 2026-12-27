import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { test } from "node:test";
import express from "express";
import session from "express-session";
import { WebSocket } from "ws";

const origin = "http://localhost:5173";
Object.assign(process.env, {
  NODE_ENV: "test",
  LOCAL_AUTH_ENABLED: "true",
  PUBLIC_URL: origin,
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
});

const { createSessionMiddleware } = await import("../dist/middleware/session.js");
const { attachTerminalGateway } = await import("../dist/controllers/terminal-controller.js");
const { InfrastructureService, AccessError } = await import("../dist/services/infrastructure-service.js");
const { encryptSecret } = await import("../dist/crypto.js");

test("la terminal usa la sesión humana y bloquea origen, rol y alcance", async () => {
  const serverId = randomUUID();
  const admin = { id: randomUUID(), email: "admin@example.test", displayName: "Admin", provider: "local", role: "admin", allowedServerIds: [serverId], permissionOverrides: {} };
  const reader = { ...admin, id: randomUUID(), role: "reader" };
  const audit = [];
  const input = [];
  let opened = 0;
  let closed = 0;
  const remote = {
    id: serverId, connector: "ssh", host: "fixture.example.test", port: 22,
    credentialCiphertext: encryptSecret(JSON.stringify({ username: "fixture", password: "fixture", hostFingerprint: "SHA256:fixture" })),
  };
  const repository = {
    async getUserById(id) { return [admin, reader].find((user) => user.id === id) ?? null; },
    async getServer(id) { return id === serverId ? remote : null; },
    async addAudit(_actor, event, _type, _id, details) { audit.push({ event, details }); },
  };
  const connector = {
    capabilities: ["terminal"],
    async openTerminal(_server, _credentials, onData, onClose) {
      opened += 1;
      onData("terminal lista\r\n");
      return {
        write(data) { input.push(data); },
        resize(cols, rows) { input.push(`${cols}x${rows}`); },
        close() { closed += 1; onClose(); },
      };
    },
  };
  const infrastructure = new InfrastructureService(repository, { ssh: connector });
  const store = new session.MemoryStore();
  const app = express();
  app.use(createSessionMiddleware(store));
  app.get("/test-login/:id", (request, response) => {
    request.session.userId = request.params.id;
    request.session.save((error) => error ? response.status(500).end() : response.status(204).end());
  });
  const server = createServer(app);
  const gateway = attachTerminalGateway(server, infrastructure, store);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = `ws://127.0.0.1:${server.address().port}/api/terminal?serverId=${serverId}`;
  const cookieFor = async (id) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/test-login/${id}`);
    assert.equal(response.status, 204);
    return response.headers.get("set-cookie").split(";")[0];
  };
  const refused = (url, headers) => new Promise((resolve, reject) => {
    const socket = new WebSocket(url, { headers });
    socket.once("unexpected-response", (_request, response) => { resolve(response.statusCode); socket.terminate(); });
    socket.once("open", () => { socket.close(); reject(new Error("La conexión debía ser rechazada")); });
    socket.once("error", reject);
  });
  try {
    const adminCookie = await cookieFor(admin.id);
    const readerCookie = await cookieFor(reader.id);
    assert.equal(await refused(address, { origin }), 401);
    assert.equal(await refused(address, { origin: "https://other.example", cookie: adminCookie }), 403);
    assert.equal(await refused(address, { origin, cookie: readerCookie }), 403);
    assert.equal(opened, 0);

    const socket = new WebSocket(address, { headers: { origin, cookie: adminCookie } });
    const messages = [];
    socket.on("message", (raw) => messages.push(JSON.parse(raw.toString())));
    await once(socket, "open");
    for (let attempt = 0; attempt < 30 && !messages.some((message) => message.type === "ready"); attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    assert.ok(messages.some((message) => message.type === "ready"));
    assert.ok(messages.some((message) => message.type === "data" && message.data.includes("terminal lista")));
    socket.send(JSON.stringify({ type: "input", data: "pwd\r" }));
    socket.send(JSON.stringify({ type: "resize", cols: 100, rows: 30 }));
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.deepEqual(input, ["pwd\r", "100x30"]);
    socket.close();
    await once(socket, "close");
    for (let attempt = 0; attempt < 30 && closed === 0; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    assert.equal(closed, 1);
    assert.deepEqual(audit.filter((item) => item.event.startsWith("server.terminal.")).map((item) => item.event), [
      "server.terminal.denied", "server.terminal.opened", "server.terminal.closed",
    ]);

    await assert.rejects(infrastructure.openTerminal({ ...admin, permissionOverrides: { "servers:terminal": false } }, serverId, () => {}, () => {}), AccessError);
    assert.equal(opened, 1);
  } finally {
    gateway.close();
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});
