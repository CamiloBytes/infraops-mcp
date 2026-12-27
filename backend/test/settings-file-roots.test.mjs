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
const scopedAdminId = randomUUID();
const admin = { id: adminId, email: "admin@test.local", displayName: "Admin", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const reader = { id: readerId, email: "reader@test.local", displayName: "Reader", role: "reader", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const scopedAdmin = { id: scopedAdminId, email: "scoped@test.local", displayName: "Scoped", role: "admin", provider: "local", allowedServerIds: [], permissionOverrides: {} };
const users = [admin, reader, scopedAdmin];
const audits = [];

const windowsId = randomUUID();
const linuxId = randomUUID();
const windowsCredential = "credential-ciphertext-windows";
const linuxCredential = "credential-ciphertext-linux";
let servers = [
  {
    id: windowsId,
    name: "Windows Demo",
    host: "windows.example.test",
    os: "windows",
    connector: "winrm",
    port: 5986,
    location: "on_premise",
    tags: ["web"],
    fileRoots: [],
    credentialConfigured: true,
    credentialCiphertext: windowsCredential,
    createdAt: "2026-12-26T00:00:00.000Z",
  },
  {
    id: linuxId,
    name: "Linux Demo",
    host: "linux.example.test",
    os: "linux",
    connector: "ssh",
    port: 22,
    location: "on_premise",
    tags: [],
    fileRoots: ["/srv/demo"],
    credentialConfigured: true,
    credentialCiphertext: linuxCredential,
    createdAt: "2026-12-26T00:00:00.000Z",
  },
];

function publicServer(server) {
  const { credentialCiphertext: _ciphertext, ...publicRecord } = server;
  return publicRecord;
}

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
  async getServer(id) {
    const server = servers.find((item) => item.id === id);
    return server ? { ...server } : null;
  },
  async listServers(scope) {
    return servers
      .filter((server) => scope.allowedServerIds === null || scope.allowedServerIds.includes(server.id))
      .map(publicServer);
  },
  async updateServer(id, input) {
    const index = servers.findIndex((item) => item.id === id);
    if (index < 0) return null;
    servers[index] = { ...servers[index], ...input };
    return publicServer(servers[index]);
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

async function login(email) {
  const result = await request("/api/auth/local", { method: "POST", body: { email, password } });
  assert.equal(result.status, 200);
  return result.setCookie.split(";")[0];
}

test("raíces permitidas: admin lista servidores con valores efectivos y permisos", async () => {
  const adminCookie = await login(admin.email);
  const listed = await request("/api/settings/file-roots", { cookie: adminCookie });
  assert.equal(listed.status, 200);
  assert.equal(listed.json.servers.length, 2);

  const windows = listed.json.servers.find((item) => item.id === windowsId);
  assert.equal(windows.usesDefaults, true);
  assert.deepEqual(windows.fileRoots, []);
  assert.deepEqual(windows.effectiveFileRoots, ["C:\\inetpub", "C:\\Shares"]);
  assert.deepEqual(windows.defaultFileRoots, ["C:\\inetpub", "C:\\Shares"]);

  const linux = listed.json.servers.find((item) => item.id === linuxId);
  assert.equal(linux.usesDefaults, false);
  assert.deepEqual(linux.effectiveFileRoots, ["/srv/demo"]);

  const forbidden = await request("/api/settings/file-roots", { cookie: await login(reader.email) });
  assert.equal(forbidden.status, 403);

  const scoped = await request("/api/settings/file-roots", { cookie: await login(scopedAdmin.email) });
  assert.equal(scoped.status, 200);
  assert.deepEqual(scoped.json.servers, []);
});

test("raíces permitidas: admin guarda, normaliza, audita y conserva credenciales", async () => {
  const adminCookie = await login(admin.email);
  const updated = await request(`/api/settings/file-roots/${windowsId}`, {
    method: "PUT",
    cookie: adminCookie,
    body: { fileRoots: ["C:/Users/Administrador/Downloads/", "C:\\Users\\Administrador\\Downloads"] },
  });
  assert.equal(updated.status, 200);
  assert.equal(updated.json.server.usesDefaults, false);
  assert.deepEqual(updated.json.server.fileRoots, ["C:\\Users\\Administrador\\Downloads"]);
  assert.deepEqual(updated.json.server.effectiveFileRoots, ["C:\\Users\\Administrador\\Downloads"]);

  const stored = servers.find((item) => item.id === windowsId);
  assert.deepEqual(stored.fileRoots, ["C:\\Users\\Administrador\\Downloads"]);
  assert.equal(stored.credentialCiphertext, windowsCredential);
  assert.equal(stored.name, "Windows Demo");
  assert.equal(stored.host, "windows.example.test");

  const audit = audits.find((event) => event.eventType === "server.file_roots.updated" && event.targetId === windowsId);
  assert.ok(audit);
  assert.equal(audit.details.rootCount, 1);
  assert.equal(audit.details.usesDefaults, false);
  assert.deepEqual(JSON.parse(audit.details.fileRoots), ["C:\\Users\\Administrador\\Downloads"]);

  const linuxUpdated = await request(`/api/settings/file-roots/${linuxId}`, {
    method: "PUT",
    cookie: adminCookie,
    body: { fileRoots: ["/var/www/html/", "/srv/datos"] },
  });
  assert.equal(linuxUpdated.status, 200);
  assert.deepEqual(linuxUpdated.json.server.fileRoots, ["/var/www/html", "/srv/datos"]);
  assert.equal(linuxUpdated.json.server.usesDefaults, false);
});

test("raíces permitidas: rechaza rutas inválidas, demasiadas entradas y falta de permiso o alcance", async () => {
  const adminCookie = await login(admin.email);
  const invalidWindows = ["Downloads", "C:\\", "C:\\Users\\..\\Windows", "C:\\bad\u0000path", ""];
  for (const path of invalidWindows) {
    const result = await request(`/api/settings/file-roots/${windowsId}`, {
      method: "PUT",
      cookie: adminCookie,
      body: { fileRoots: [path] },
    });
    assert.equal(result.status, 400, `ruta inválida: ${JSON.stringify(path)}`);
  }

  const tooMany = await request(`/api/settings/file-roots/${windowsId}`, {
    method: "PUT",
    cookie: adminCookie,
    body: { fileRoots: Array.from({ length: 21 }, (_, index) => `C:\\Carpeta${index}`) },
  });
  assert.equal(tooMany.status, 400);

  const invalidLinux = ["/", "/var/../etc", "var/www"];
  for (const path of invalidLinux) {
    const result = await request(`/api/settings/file-roots/${linuxId}`, {
      method: "PUT",
      cookie: adminCookie,
      body: { fileRoots: [path] },
    });
    assert.equal(result.status, 400, `ruta inválida: ${path}`);
  }

  const forbidden = await request(`/api/settings/file-roots/${windowsId}`, {
    method: "PUT",
    cookie: await login(reader.email),
    body: { fileRoots: ["C:\\Users\\Administrador\\Downloads"] },
  });
  assert.equal(forbidden.status, 403);

  const outOfScope = await request(`/api/settings/file-roots/${windowsId}`, {
    method: "PUT",
    cookie: await login(scopedAdmin.email),
    body: { fileRoots: ["C:\\Users\\Administrador\\Downloads"] },
  });
  assert.equal(outOfScope.status, 403);

  const restored = await request(`/api/settings/file-roots/${windowsId}`, {
    method: "PUT",
    cookie: adminCookie,
    body: { fileRoots: [] },
  });
  assert.equal(restored.status, 200);
  assert.equal(restored.json.server.usesDefaults, true);
  assert.deepEqual(restored.json.server.effectiveFileRoots, ["C:\\inetpub", "C:\\Shares"]);
  assert.deepEqual(servers.find((item) => item.id === windowsId).fileRoots, []);
});

test("cleanup", () => {
  server.close();
});
