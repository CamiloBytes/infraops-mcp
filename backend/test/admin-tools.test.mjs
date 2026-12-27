import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";

Object.assign(process.env, {
  NODE_ENV: "test",
  LOCAL_AUTH_ENABLED: "true",
  PUBLIC_URL: "http://localhost:5173",
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
});

const { encryptSecret } = await import("../dist/crypto.js");
const { InfrastructureService, AccessError, ValidationError } = await import("../dist/services/infrastructure-service.js");

const serverId = randomUUID();
const outsideServerId = randomUUID();
let commandOutput = "infraops-fixture\n";
const remote = {
  id: serverId,
  name: "fixture",
  host: "fixture.invalid",
  os: "linux",
  connector: "ssh",
  port: 22,
  location: "on_premise",
  tags: [],
  createdAt: new Date(0).toISOString(),
  credentialCiphertext: encryptSecret(JSON.stringify({ username: "fixture", password: "fixture-secret", hostFingerprint: "SHA256:fixture" })),
};
const reader = { id: randomUUID(), role: "reader", allowedServerIds: [serverId], permissionOverrides: {} };
const readerWithExecOverride = { ...reader, id: randomUUID(), permissionOverrides: { "servers:exec": true } };
const admin = { ...reader, id: randomUUID(), role: "admin" };
const adminWithoutExec = { ...admin, id: randomUUID(), permissionOverrides: { "servers:exec": false } };
const calls = [];
const audit = [];
const connector = {
  capabilities: ["admin"],
  async listFiles() {
    calls.push(["list"]);
    return [{ fileName: "index.html", size: 31, modifiedAt: new Date(0).toISOString() }];
  },
  async downloadFile(_server, _credentials, fileName) {
    calls.push(["download", fileName]);
    return Buffer.from("<!doctype html><html></html>", "utf8");
  },
  async writeIndexFile(_server, _credentials, content) {
    calls.push(["write", Buffer.from(content)]);
  },
  async runAdminCommand(_server, _credentials, command) {
    calls.push(["command", command]);
    return commandOutput;
  },
};
const repository = {
  async getServer(id) { return id === serverId ? remote : null; },
  async addAudit(actorId, event, targetType, targetId, details) { audit.push({ actorId, event, targetType, targetId, details }); },
};
const service = new InfrastructureService(repository, { ssh: connector, winrm: connector });

test("archivos MCP respetan permisos y alcance, y auditan sin credenciales ni contenido", async () => {
  const files = await service.listServerFiles(reader, serverId);
  assert.equal(files[0].fileName, "index.html");
  const downloaded = await service.downloadServerFile(reader, serverId, "index.html");
  assert.equal(downloaded.content.toString("utf8"), "<!doctype html><html></html>");

  await assert.rejects(service.downloadServerFile(reader, outsideServerId, "index.html"), AccessError);
  await assert.rejects(service.downloadServerFile(reader, serverId, "../private"), ValidationError);
  assert.deepEqual(calls.map(([name]) => name), ["list", "download"]);

  const records = audit.filter((event) => event.event.startsWith("server.admin."));
  assert.ok(records.some((event) => event.event === "server.admin.operation" && event.details.operation === "files.download"));
  assert.ok(records.some((event) => event.event === "server.admin.denied" && event.details.outcome === "denied"));
  assert.doesNotMatch(JSON.stringify(records), /fixture-secret|doctype html/i);
});

test("escritura y despliegue aceptan solo index.html, UTF-8 y hasta 1 MiB", async () => {
  const html = "<!doctype html><html><body>ok</body></html>";
  const written = await service.writeServerFile(admin, serverId, "index.html", html);
  assert.equal(written.bytesWritten, Buffer.byteLength(html));

  const deployed = await service.deployServerFile(admin, serverId, html);
  assert.equal(deployed.fileName, "index.html");
  assert.equal(deployed.deployed, true);

  await assert.rejects(service.writeServerFile(admin, serverId, "../index.html", html), ValidationError);
  await assert.rejects(service.writeServerFile(admin, serverId, "nginx.conf", html), ValidationError);
  await assert.rejects(service.writeServerFile(admin, serverId, "index.html", "x".repeat(1024 * 1024 + 1)), ValidationError);
  await assert.rejects(service.deployServerFile(admin, serverId, "<html>incompleto"), ValidationError);
  await assert.rejects(service.deployServerFile(admin, serverId, "\uD800"), ValidationError);

  assert.deepEqual(calls.filter(([name]) => name === "write").map(([, content]) => content.toString("utf8")), [html, html]);
  const writeAudits = audit.filter((event) => event.event === "server.admin.operation" && event.details.operation.startsWith("files."));
  assert.ok(writeAudits.every((event) => event.details.fileName === "index.html" || event.details.operation === "files.list"));
  assert.doesNotMatch(JSON.stringify(writeAudits), /body>ok|incompleto/);
});

test("commands estructurados exigen Root/Admin y servers:exec, sin shell arbitraria", async () => {
  await assert.rejects(service.runAdminCommand(readerWithExecOverride, serverId, "nginx_reload"), AccessError);
  await assert.rejects(service.runAdminCommand(adminWithoutExec, serverId, "nginx_reload"), AccessError);
  await assert.rejects(service.runAdminCommand(admin, serverId, "nginx_reload; id"), ValidationError);
  const result = await service.runAdminCommand(admin, serverId, "nginx_reload");
  assert.deepEqual(result, { command: "nginx_reload", output: "infraops-fixture\n" });
  commandOutput = "x".repeat(70 * 1024);
  const bounded = await service.runAdminCommand(admin, serverId, "nginx_status");
  assert.equal(bounded.output.length, 64 * 1024);
  assert.deepEqual(calls.filter(([name]) => name === "command"), [["command", "nginx_reload"], ["command", "nginx_status"]]);
  assert.ok(audit.some((event) => event.event === "server.admin.operation" && event.details.command === "nginx_reload"));
});
