import assert from "node:assert/strict";
import { once } from "node:events";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";

const runtimeDir = mkdtempSync(join(tmpdir(), "infraops-setup-"));
process.env.INFRAOPS_RUNTIME_DIR = runtimeDir;
process.env.NODE_ENV = "test";
delete process.env.SESSION_SECRET;
delete process.env.CREDENTIAL_ENCRYPTION_KEY;
delete process.env.DATABASE_URL;

const { createSetupApp } = await import("../dist/setup/index.js");
const { loadRuntimeConfig } = await import("../dist/runtime/index.js");

let server;
let url;

before(async () => {
  const app = createSetupApp({ verifyDatabase: async () => {} });
  server = createServer(app);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  url = `http://127.0.0.1:${address.port}`;
});

after(() => {
  server?.close();
  rmSync(runtimeDir, { recursive: true, force: true });
});

function postSetup(payload) {
  return fetch(url + "/api/setup", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
}

test("sirve la página del asistente", async () => {
  const response = await fetch(url + "/");
  assert.equal(response.status, 200);
  const html = await response.text();
  assert.match(html, /Instalación de InfraOps/);
  assert.match(html, /\/api\/setup/);
});

test("reporta que no está instalado antes de configurar", async () => {
  const response = await fetch(url + "/api/setup");
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.installed, false);
});

test("completa la instalación y persiste configuración, secretos y certificado", async () => {
  const response = await postSetup({
    deployment: "native",
    database: "external",
    databaseUrl: "postgresql://user:pass@db.example.com:5432/infraops",
    publicUrl: "https://infraops.example.com",
    adminEmail: "admin@example.com",
    adminPassword: "password123",
  });
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.ok, true);
  assert.equal(body.restart, true);

  const config = loadRuntimeConfig();
  assert.equal(config.installed, true);
  assert.equal(config.deployment, "native");
  assert.equal(config.database.mode, "external");
  assert.equal(config.database.url, "postgresql://user:pass@db.example.com:5432/infraops");
  assert.equal(config.publicUrl, "https://infraops.example.com");
  assert.equal(config.admin.email, "admin@example.com");
  assert.notEqual(config.admin.passwordHash, "password123");
  assert.ok(config.admin.passwordHash.length > 20);
  assert.equal(config.tls.mode, "selfsigned");
  assert.ok(config.tls.certFile && existsSync(config.tls.certFile));
  assert.ok(config.tls.keyFile && existsSync(config.tls.keyFile));
});

test("exige URL cuando la base de datos es externa", async () => {
  const response = await postSetup({
    deployment: "native",
    database: "external",
    publicUrl: "http://localhost:3000",
    adminEmail: "admin@example.com",
    adminPassword: "password123",
  });
  assert.equal(response.status, 400);
  const body = await response.json();
  assert.match(body.error, /URL/);
});

test("rechaza datos inválidos", async () => {
  const response = await postSetup({
    deployment: "native",
    database: "local",
    publicUrl: "no-es-una-url",
    adminEmail: "sin-correo",
    adminPassword: "corta",
  });
  assert.equal(response.status, 400);
  const body = await response.json();
  assert.ok(body.error);
});
