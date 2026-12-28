import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { test } from "node:test";
import bcrypt from "bcryptjs";
import session from "express-session";

Object.assign(process.env, {
  NODE_ENV: "test",
  LOCAL_AUTH_ENABLED: "true",
  PUBLIC_URL: "http://localhost:5173",
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
});

const { createApp } = await import("../dist/app.js");

const password = "password123";
const passwordHash = await bcrypt.hash(password, 4);
const admin = { id: randomUUID(), email: "admin@test.local", displayName: "Admin", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const reader = { id: randomUUID(), email: "reader@test.local", displayName: "Reader", role: "reader", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const root = { id: randomUUID(), email: "root@test.local", displayName: "Root", role: "root", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const scopedAdmin = { id: randomUUID(), email: "scoped@test.local", displayName: "Admin acotado", role: "admin", provider: "local", allowedServerIds: [randomUUID()], permissionOverrides: {} };
const users = [admin, reader, root, scopedAdmin];
const credentials = new Map(users.map((user) => [user.email.toLowerCase(), passwordHash]));
const audits = [];

const repository = {
  async getLocalUserCredentials(email) {
    const normalized = String(email).toLowerCase();
    const user = users.find((item) => item.email.toLowerCase() === normalized);
    return user ? { user, passwordHash: credentials.get(normalized) ?? null } : null;
  },
  async findUserByEmail(email) {
    const normalized = String(email).toLowerCase();
    return users.find((item) => item.email.toLowerCase() === normalized) ?? null;
  },
  async getUserById(id) { return users.find((item) => item.id === id) ?? null; },
  async listUsers() { return [...users]; },
  async createLocalUser(input) {
    if (users.some((item) => item.email.toLowerCase() === input.email.toLowerCase())) return null;
    const user = {
      id: randomUUID(),
      email: input.email,
      displayName: input.displayName,
      role: input.role,
      provider: "local",
      allowedServerIds: input.allowedServerIds,
      permissionOverrides: {},
    };
    users.push(user);
    credentials.set(input.email.toLowerCase(), input.passwordHash);
    return user;
  },
  async updateUserPolicy(id, role, allowedServerIds, permissionOverrides) {
    const index = users.findIndex((item) => item.id === id);
    if (index < 0) return null;
    users[index] = { ...users[index], role, allowedServerIds, permissionOverrides };
    return users[index];
  },
  async addAudit(actorId, eventType, targetType, targetId, details) {
    audits.push({ actorId, eventType, targetType, targetId, details });
  },
};

const app = createApp({ repository, registry: {}, sessionStore: new session.MemoryStore() });
const server = createServer(app).listen(0, "127.0.0.1");
await once(server, "listening");
const base = `http://127.0.0.1:${server.address().port}`;

async function request(path, { method = "GET", cookie, body } = {}) {
  const response = await fetch(base + path, {
    method,
    headers: {
      "content-type": "application/json",
      origin: "http://localhost:5173",
      ...(cookie ? { cookie } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, setCookie: response.headers.get("set-cookie"), json: text ? JSON.parse(text) : null };
}

async function login(email, supplied = password) {
  const result = await request("/api/auth/local", { method: "POST", body: { email, password: supplied } });
  assert.equal(result.status, 200);
  return result.setCookie.split(";")[0];
}

test("usuarios locales: admin crea cuentas para aprobaciones, inicia sesión y audita sin exponer contraseña", async () => {
  const adminCookie = await login(admin.email);
  const created = await request("/api/settings/users", {
    method: "POST",
    cookie: adminCookie,
    body: {
      email: "  Aprobador.Uno@Test.Local ",
      displayName: "  Aprobador Uno  ",
      role: "admin",
      password: "ClaveSegura-2026!",
      allowedServerIds: null,
    },
  });
  assert.equal(created.status, 201);
  assert.equal(created.json.user.email, "aprobador.uno@test.local");
  assert.equal(created.json.user.displayName, "Aprobador Uno");
  assert.equal(created.json.user.role, "admin");
  assert.equal(created.json.user.provider, "local");
  assert.equal(created.json.user.allowedServerIds, null);
  assert.equal("password" in created.json.user, false);
  assert.equal("passwordHash" in created.json.user, false);
  assert.equal(JSON.stringify(created.json).includes("ClaveSegura-2026!"), false);
  assert.ok(audits.some((event) => event.eventType === "user.local.created" && event.targetId === created.json.user.id && event.actorId === admin.id && event.details.role === "admin"));

  assert.ok(await login("aprobador.uno@test.local", "ClaveSegura-2026!"));

  const duplicate = await request("/api/settings/users", {
    method: "POST",
    cookie: adminCookie,
    body: { email: "APROBADOR.UNO@test.local", displayName: "Duplicado", role: "operator", password: "ClaveSegura-2026!" },
  });
  assert.equal(duplicate.status, 400);
  assert.match(duplicate.json.error, /Ya existe una cuenta/);

  const invalidPassword = await request("/api/settings/users", {
    method: "POST",
    cookie: adminCookie,
    body: { email: "corta@test.local", displayName: "Clave corta", role: "operator", password: "corta" },
  });
  assert.equal(invalidPassword.status, 400);

  const invalidName = await request("/api/settings/users", {
    method: "POST",
    cookie: adminCookie,
    body: { email: "sin-nombre@test.local", displayName: " ", role: "operator", password: "ClaveSegura-2026!" },
  });
  assert.equal(invalidName.status, 400);
});

test("usuarios locales: respeta permisos y alcance de quien crea", async () => {
  const adminCookie = await login(admin.email);
  const rootAttempt = await request("/api/settings/users", {
    method: "POST",
    cookie: adminCookie,
    body: { email: "root2@test.local", displayName: "Root dos", role: "root", password: "ClaveSegura-2026!" },
  });
  assert.equal(rootAttempt.status, 403);

  const readerCookie = await login(reader.email);
  const forbidden = await request("/api/settings/users", {
    method: "POST",
    cookie: readerCookie,
    body: { email: "otro@test.local", displayName: "Otro", role: "operator", password: "ClaveSegura-2026!" },
  });
  assert.equal(forbidden.status, 403);

  const scopedCookie = await login(scopedAdmin.email);
  const generalScope = await request("/api/settings/users", {
    method: "POST",
    cookie: scopedCookie,
    body: { email: "general@test.local", displayName: "Alcance general", role: "operator", password: "ClaveSegura-2026!", allowedServerIds: null },
  });
  assert.equal(generalScope.status, 403);

  const outsideScope = await request("/api/settings/users", {
    method: "POST",
    cookie: scopedCookie,
    body: { email: "fuera@test.local", displayName: "Fuera", role: "operator", password: "ClaveSegura-2026!", allowedServerIds: [randomUUID()] },
  });
  assert.equal(outsideScope.status, 403);

  const withinScope = await request("/api/settings/users", {
    method: "POST",
    cookie: scopedCookie,
    body: { email: "dentro@test.local", displayName: "Dentro", role: "operator", password: "ClaveSegura-2026!", allowedServerIds: scopedAdmin.allowedServerIds },
  });
  assert.equal(withinScope.status, 201);
  assert.deepEqual(withinScope.json.user.allowedServerIds, scopedAdmin.allowedServerIds);

  const rootCookie = await login(root.email);
  const rootCreated = await request("/api/settings/users", {
    method: "POST",
    cookie: rootCookie,
    body: { email: "root2@test.local", displayName: "Root dos", role: "root", password: "ClaveSegura-2026!" },
  });
  assert.equal(rootCreated.status, 201);
  assert.equal(rootCreated.json.user.role, "root");
});

test("cleanup", () => {
  server.close();
});
