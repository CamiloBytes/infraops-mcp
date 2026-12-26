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
const adminId = randomUUID();
const readerId = randomUUID();
const admin = { id: adminId, email: "admin@test.local", displayName: "Admin", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const reader = { id: readerId, email: "reader@test.local", displayName: "Reader", role: "reader", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const users = [admin, reader];
const rolePermissions = new Map();
const audits = [];

const repository = {
  async getLocalUserCredentials(email) {
    const user = users.find((item) => item.email === email);
    return user ? { user, passwordHash } : null;
  },
  async verifyLocalUser(email, supplied) {
    const user = users.find((item) => item.email === email);
    return user && supplied === password ? user : null;
  },
  async getUserById(id) { return users.find((item) => item.id === id) ?? null; },
  async listUsers() { return users; },
  async updateUserPolicy(id, role, allowedServerIds, permissionOverrides) {
    const index = users.findIndex((item) => item.id === id);
    if (index < 0) return null;
    users[index] = { ...users[index], role, allowedServerIds, permissionOverrides };
    return users[index];
  },
  async listRolePermissions() { return [...rolePermissions.entries()].map(([role, overrides]) => ({ role, overrides })); },
  async getRolePermission(role) { return rolePermissions.get(role) ?? null; },
  async upsertRolePermission(role, overrides) { rolePermissions.set(role, overrides); return overrides; },
  async addAudit(actorId, eventType, targetType, targetId, details) { audits.push({ actorId, eventType, targetType, targetId, details }); },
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

async function login(email) {
  const result = await request("/api/auth/local", { method: "POST", body: { email, password } });
  assert.equal(result.status, 200);
  return result.setCookie.split(";")[0];
}

test("roles: admin lee la matriz, agrega un permiso al rol y queda auditado", async () => {
  const adminCookie = await login(admin.email);
  const initial = await request("/api/settings/roles", { cookie: adminCookie });
  assert.equal(initial.status, 200);
  assert.ok(initial.json.permissions.includes("audit:read"));
  assert.deepEqual(initial.json.roles.reader, {});

  const updated = await request("/api/settings/roles", {
    method: "POST", cookie: adminCookie, body: { role: "reader", permission: "audit:read", enabled: true },
  });
  assert.equal(updated.status, 200);
  assert.deepEqual(updated.json.overrides, { "audit:read": true });
  assert.ok(audits.some((event) => event.eventType === "role.permission.updated" && event.targetId === "reader"));

  // /api/auth/me expone los permisos de rol al frontend
  const me = await request("/api/auth/me", { cookie: await login(reader.email) });
  assert.equal(me.status, 200);
  assert.deepEqual(me.json.user.rolePermissions, { "audit:read": true });

  // reader no puede gestionar roles ni permisos
  const forbidden = await request("/api/settings/roles", { cookie: await login(reader.email) });
  assert.equal(forbidden.status, 403);
});

test("roles: protege permisos críticos del rol root y del propio rol", async () => {
  const adminCookie = await login(admin.email);
  const rootProtected = await request("/api/settings/roles", {
    method: "POST", cookie: adminCookie, body: { role: "root", permission: "settings:manage", enabled: false },
  });
  assert.equal(rootProtected.status, 403);

  const selfProtected = await request("/api/settings/roles", {
    method: "POST", cookie: adminCookie, body: { role: "admin", permission: "permissions:manage", enabled: false },
  });
  assert.equal(selfProtected.status, 403);

  const unknown = await request("/api/settings/roles", {
    method: "POST", cookie: adminCookie, body: { role: "reader", permission: "no:existe", enabled: true },
  });
  assert.equal(unknown.status, 400);
});

test("usuario: crear excepción, restablecer (enabled null) y quitar al coincidir con el rol", async () => {
  const adminCookie = await login(admin.email);

  const setOverride = await request("/api/settings/permissions", {
    method: "POST", cookie: adminCookie, body: { userId: readerId, permission: "audit:read", enabled: false },
  });
  assert.equal(setOverride.status, 200);
  assert.deepEqual(setOverride.json.permissionOverrides, { "audit:read": false });

  const reset = await request("/api/settings/permissions", {
    method: "POST", cookie: adminCookie, body: { userId: readerId, permission: "audit:read", enabled: null },
  });
  assert.equal(reset.status, 200);
  assert.deepEqual(reset.json.permissionOverrides, {});

  const selfReset = await request("/api/settings/permissions", {
    method: "POST", cookie: adminCookie, body: { userId: adminId, permission: "settings:manage", enabled: false },
  });
  assert.equal(selfReset.status, 403);
});

test("cleanup", () => {
  server.close();
});
