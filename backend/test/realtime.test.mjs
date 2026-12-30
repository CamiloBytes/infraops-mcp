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
const { attachRealtimeGateway } = await import("../dist/controllers/realtime-controller.js");
const { RealtimeHub } = await import("../dist/realtime/hub.js");
const { instrumentRepository, instrumentCloudRepository } = await import("../dist/realtime/audit.js");
const { InfrastructureService } = await import("../dist/services/infrastructure-service.js");

const admin = { id: randomUUID(), email: "admin@example.test", displayName: "Admin", provider: "local", role: "admin", allowedServerIds: null, permissionOverrides: {} };
const reader = { id: randomUUID(), email: "reader@example.test", displayName: "Lector", provider: "local", role: "reader", allowedServerIds: null, permissionOverrides: {} };
const scoped = { id: randomUUID(), email: "scoped@example.test", displayName: "Acotado", provider: "local", role: "admin", allowedServerIds: [], permissionOverrides: {} };
const users = [admin, reader, scoped];

function createFixture(options = {}, hubOptions = {}) {
  const hub = new RealtimeHub(hubOptions);
  const repository = {
    async getUserById(id) { return users.find((user) => user.id === id) ?? null; },
    async addAudit() {},
  };
  const infrastructure = new InfrastructureService(repository, {}, undefined, hub);
  const store = new session.MemoryStore();
  const sessionIds = new Map();
  const app = express();
  app.use(createSessionMiddleware(store));
  app.get("/test-login/:id", (request, response) => {
    request.session.userId = request.params.id;
    sessionIds.set(request.params.id, request.sessionID);
    request.session.save((error) => error ? response.status(500).end() : response.status(204).end());
  });
  const server = createServer(app);
  const gateway = attachRealtimeGateway(server, hub, infrastructure, store, options);
  return { hub, store, sessionIds, server, gateway };
}

async function start(fixture) {
  fixture.server.listen(0, "127.0.0.1");
  await once(fixture.server, "listening");
  fixture.port = fixture.server.address().port;
}

async function stop(fixture) {
  fixture.gateway.close();
  await new Promise((resolve, reject) => fixture.server.close((error) => error ? reject(error) : resolve()));
}

async function cookieFor(fixture, id) {
  const response = await fetch(`http://127.0.0.1:${fixture.port}/test-login/${id}`);
  assert.equal(response.status, 204);
  return response.headers.get("set-cookie").split(";")[0];
}

function refused(port, url, headers) {
  return new Promise((resolve, reject) => {
    const socket = new WebSocket(url, { headers });
    socket.once("unexpected-response", (_request, response) => { resolve(response.statusCode); socket.terminate(); });
    socket.once("open", () => { socket.close(); reject(new Error("La conexión debía ser rechazada")); });
    socket.once("error", reject);
  });
}

async function connect(fixture, cookie) {
  const socket = new WebSocket(`ws://127.0.0.1:${fixture.port}/api/events`, { headers: { origin, cookie } });
  const messages = [];
  socket.on("message", (raw) => messages.push(JSON.parse(raw.toString())));
  const closed = new Promise((resolve) => socket.once("close", (code, reason) => resolve({ code, reason: reason.toString() })));
  await once(socket, "open");
  return { socket, messages, closed };
}

async function waitFor(predicate, timeoutMs = 1500) {
  const started = Date.now();
  while (!predicate()) {
    if (Date.now() - started > timeoutMs) throw new Error("Tiempo de espera agotado");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

function waitClose(connection) {
  return connection.closed;
}

test("tiempo real: autentica sesión y origen, y anuncia temas permitidos", async () => {
  const fixture = createFixture();
  try {
    await start(fixture);
    const url = `ws://127.0.0.1:${fixture.port}/api/events`;
    const adminCookie = await cookieFor(fixture, admin.id);
    const readerCookie = await cookieFor(fixture, reader.id);
    assert.equal(await refused(fixture.port, url, { origin }), 401);
    assert.equal(await refused(fixture.port, url, { origin: "https://other.example", cookie: adminCookie }), 403);
    assert.equal(await refused(fixture.port, url, { origin, cookie: adminCookie, authorization: "Bearer token" }), 403);
    assert.equal(await refused(fixture.port, `${url}?since=1`, { origin, cookie: adminCookie }), 400);
    const unknownCookie = await cookieFor(fixture, randomUUID());
    assert.equal(await refused(fixture.port, url, { origin, cookie: unknownCookie }), 401);

    const adminConnection = await connect(fixture, adminCookie);
    await waitFor(() => adminConnection.messages.some((message) => message.type === "hello"));
    const adminHello = adminConnection.messages.find((message) => message.type === "hello");
    assert.equal(adminHello.protocol, 1);
    assert.ok(adminHello.topics.includes("audit"));
    assert.ok(adminHello.topics.includes("settings"));
    assert.ok(adminHello.topics.includes("tokens"));
    assert.equal(typeof adminHello.latestEventId, "number");
    adminConnection.socket.close();

    const readerConnection = await connect(fixture, readerCookie);
    await waitFor(() => readerConnection.messages.some((message) => message.type === "hello"));
    const readerHello = readerConnection.messages.find((message) => message.type === "hello");
    assert.ok(readerHello.topics.includes("operations"));
    assert.ok(readerHello.topics.includes("tokens"));
    assert.equal(readerHello.topics.includes("audit"), false);
    assert.equal(readerHello.topics.includes("settings"), false);
    assert.equal(readerHello.topics.includes("users"), false);
    readerConnection.socket.close();
  } finally {
    await stop(fixture);
  }
});

test("tiempo real: entrega eventos por tema, permiso, alcance y propiedad", async () => {
  const fixture = createFixture();
  try {
    await start(fixture);
    const adminConnection = await connect(fixture, await cookieFor(fixture, admin.id));
    const readerConnection = await connect(fixture, await cookieFor(fixture, reader.id));
    const scopedConnection = await connect(fixture, await cookieFor(fixture, scoped.id));
    for (const connection of [adminConnection, readerConnection, scopedConnection]) {
      await waitFor(() => connection.messages.some((message) => message.type === "hello"));
    }
    adminConnection.socket.send(JSON.stringify({ type: "subscribe", topics: ["operations", "servers", "audit", "tokens"] }));
    readerConnection.socket.send(JSON.stringify({ type: "subscribe", topics: ["operations", "tokens"] }));
    scopedConnection.socket.send(JSON.stringify({ type: "subscribe", topics: ["servers"] }));
    await waitFor(() => adminConnection.messages.some((message) => message.type === "subscribed"));
    await waitFor(() => readerConnection.messages.some((message) => message.type === "subscribed"));
    await waitFor(() => scopedConnection.messages.some((message) => message.type === "subscribed"));

    readerConnection.socket.send(JSON.stringify({ type: "subscribe", topics: ["audit"] }));
    await waitFor(() => readerConnection.messages.some((message) => message.type === "error" && message.code === "FORBIDDEN_TOPIC"));

    readerConnection.socket.send(JSON.stringify({ type: "ping", t: 42 }));
    await waitFor(() => readerConnection.messages.some((message) => message.type === "pong" && message.t === 42));

    const serverId = randomUUID();
    fixture.hub.publish({
      topic: "operations", type: "operation.requested", serverId, resourceId: randomUUID(),
      actorId: admin.id, requestedBy: admin.id, payload: { summary: "Cambio de otro usuario" },
    });
    await waitFor(() => adminConnection.messages.some((message) => message.type === "event" && message.event.type === "operation.requested"));
    assert.equal(readerConnection.messages.some((message) => message.type === "event"), false);

    fixture.hub.publish({
      topic: "operations", type: "operation.requested", serverId, resourceId: randomUUID(),
      actorId: reader.id, requestedBy: reader.id, payload: { summary: "Solicitud propia del lector" },
    });
    await waitFor(() => readerConnection.messages.some((message) => message.type === "event" && message.event.requestedBy === reader.id));
    assert.ok(adminConnection.messages.some((message) => message.type === "event" && message.event.requestedBy === reader.id));

    fixture.hub.publish({ topic: "servers", type: "server.updated", serverId, resourceId: serverId, actorId: admin.id, payload: { eventType: "server.updated" } });
    await waitFor(() => adminConnection.messages.some((message) => message.type === "event" && message.event.topic === "servers"));
    assert.equal(scopedConnection.messages.some((message) => message.type === "event"), false);

    fixture.hub.publish({ topic: "tokens", type: "token.updated", actorId: admin.id, payload: { eventType: "auth.api-token.created" } });
    await waitFor(() => adminConnection.messages.some((message) => message.type === "event" && message.event.topic === "tokens"));
    assert.equal(readerConnection.messages.some((message) => message.type === "event" && message.event.topic === "tokens"), false);

    fixture.hub.publish({ topic: "audit", type: "audit.appended", actorId: admin.id, payload: { eventType: "server.updated" } });
    await waitFor(() => adminConnection.messages.some((message) => message.type === "event" && message.event.topic === "audit"));
    assert.equal(readerConnection.messages.some((message) => message.type === "event" && message.event.topic === "audit"), false);

    for (const connection of [adminConnection, readerConnection, scopedConnection]) connection.socket.close();
  } finally {
    await stop(fixture);
  }
});

test("tiempo real: reproduce eventos desde since y avisa resync si el buffer se agotó", async () => {
  const fixture = createFixture({}, { maxBuffer: 3 });
  try {
    await start(fixture);
    for (let index = 0; index < 5; index += 1) {
      fixture.hub.publish({ topic: "operations", type: "operation.updated", payload: { index }, serverId: null, requestedBy: admin.id, actorId: admin.id });
    }
    const connection = await connect(fixture, await cookieFor(fixture, admin.id));
    await waitFor(() => connection.messages.some((message) => message.type === "hello"));
    const hello = connection.messages.find((message) => message.type === "hello");
    assert.equal(hello.latestEventId, 5);
    connection.socket.send(JSON.stringify({ type: "subscribe", topics: ["operations"], since: 0 }));
    await waitFor(() => connection.messages.some((message) => message.type === "resync"));
    assert.equal(connection.messages.some((message) => message.type === "event"), false);

    connection.socket.send(JSON.stringify({ type: "subscribe", topics: ["operations"], since: 3 }));
    await waitFor(() => connection.messages.filter((message) => message.type === "event").length === 2);
    const events = connection.messages.filter((message) => message.type === "event").map((message) => message.event.id);
    assert.deepEqual(events, [4, 5]);
    connection.socket.close();
  } finally {
    await stop(fixture);
  }
});

test("tiempo real: valida mensajes, limita tasa, conexiones y cierra al expirar la sesión", async () => {
  const fixture = createFixture({
    maxConnectionsPerUser: 1,
    maxInvalidMessages: 2,
    rateLimitMessages: 2,
    sessionCheckIntervalMs: 25,
    heartbeatIntervalMs: 1000,
  });
  try {
    await start(fixture);
    const adminCookie = await cookieFor(fixture, admin.id);
    const first = await connect(fixture, adminCookie);
    await waitFor(() => first.messages.some((message) => message.type === "hello"));
    assert.equal(await refused(fixture.port, `ws://127.0.0.1:${fixture.port}/api/events`, { origin, cookie: adminCookie }), 429);

    first.socket.send("no-es-json");
    await waitFor(() => first.messages.some((message) => message.type === "error" && message.code === "INVALID_MESSAGE"));
    first.socket.send(JSON.stringify({ type: "desconocido" }));
    const firstClosed = await waitClose(first);
    assert.equal(firstClosed.code, 1008);
    await new Promise((resolve) => setTimeout(resolve, 50));

    const second = await connect(fixture, adminCookie);
    await waitFor(() => second.messages.some((message) => message.type === "hello"));
    second.socket.send(JSON.stringify({ type: "ping" }));
    await waitFor(() => second.messages.some((message) => message.type === "pong"));
    second.socket.send(JSON.stringify({ type: "ping" }));
    await waitFor(() => second.messages.filter((message) => message.type === "pong").length === 2);
    second.socket.send(JSON.stringify({ type: "ping" }));
    await waitFor(() => second.messages.some((message) => message.type === "error" && message.code === "RATE_LIMITED"));
    assert.equal((await waitClose(second)).code, 1008);
    await new Promise((resolve) => setTimeout(resolve, 50));

    const third = await connect(fixture, adminCookie);
    await waitFor(() => third.messages.some((message) => message.type === "hello"));
    await new Promise((resolve, reject) => fixture.store.destroy(fixture.sessionIds.get(admin.id), (error) => error ? reject(error) : resolve()));
    const thirdClosed = await waitClose(third);
    assert.equal(thirdClosed.code, 4401);
  } finally {
    await stop(fixture);
  }
});

test("tiempo real: instrumenta auditoría, invalidaciones y repositorio cloud", async () => {
  const hub = new RealtimeHub();
  const events = [];
  hub.subscribe(() => true, (event) => events.push(event));

  const base = { async addAudit() {} };
  const repository = instrumentRepository(base, hub);
  await repository.addAudit(admin.id, "user.policy.updated", "user", reader.id, { role: "operator" });
  await repository.addAudit(admin.id, "server.created", "server", "server-1", { name: "Demo" });
  await repository.addAudit(admin.id, "operation.requested", "operation", "op-1", { serverId: "server-1" });
  await repository.addAudit(admin.id, "auth.api-token.created", "api-token", "token-1", { label: "demo" });
  const summary = events.map((event) => `${event.topic}:${event.type}`);
  assert.ok(summary.includes("audit:audit.appended"));
  assert.ok(summary.includes("users:user.updated"));
  assert.ok(summary.includes("servers:server.updated"));
  assert.ok(summary.includes("tokens:token.updated"));
  assert.equal(events.filter((event) => event.topic === "operations").length, 0);
  assert.equal(events.filter((event) => event.topic === "audit").length, 4);
  const userEvent = events.find((event) => event.topic === "users");
  assert.equal(userEvent.requestedBy, null);
  assert.deepEqual(userEvent.payload, { eventType: "user.policy.updated", targetId: reader.id, source: "audit" });
  const auditEvent = events.find((event) => event.topic === "audit");
  assert.equal(auditEvent.payload.details, undefined);

  const cloudEvents = [];
  hub.subscribe((event) => event.topic === "cloud", (event) => cloudEvents.push(event));
  const instance = { id: randomUUID(), name: "vm-1", provider: "aws", state: "running", action: "restart", instanceId: randomUUID() };
  const request = { id: randomUUID(), instanceId: instance.instanceId, action: "restart", status: "pending", requestedBy: reader.id };
  const cloudBase = {
    async importInstance() { return instance; },
    async refreshInstance() { return instance; },
    async createRequest() { return request; },
    async claimRequest() { return { ...request, status: "executing" }; },
    async finishRequest() { return { ...request, status: "submitted" }; },
  };
  const cloud = instrumentCloudRepository(cloudBase, hub);
  await cloud.importInstance({}, {}, admin.id, { eventType: "cloud.instance.imported", targetType: "cloud-instance" });
  await cloud.refreshInstance(instance.id, {});
  await cloud.createRequest(instance.instanceId, "restart", { id: reader.id, allowedServerIds: null }, { eventType: "cloud.action.requested", targetType: "cloud-action" });
  await cloud.claimRequest(request.id, { id: admin.id, allowedServerIds: null }, "executing", { eventType: "cloud.action.approved", targetType: "cloud-action" });
  await cloud.finishRequest(request.id, admin.id, ["executing"], "submitted", "ok", { eventType: "cloud.action.result", targetType: "cloud-action" });
  assert.equal(cloudEvents.length, 5);
  assert.equal(cloudEvents[0].type, "cloud.instance.updated");
  assert.equal(cloudEvents[2].type, "cloud.action.updated");
  assert.equal(cloudEvents[2].requestedBy, reader.id);
  assert.equal(cloudEvents[2].serverId, request.instanceId);
  assert.equal(cloudEvents[4].payload.status, "submitted");
  assert.ok(events.some((event) => event.topic === "audit" && event.payload.eventType === "cloud.action.result"));
});
