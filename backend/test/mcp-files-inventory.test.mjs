import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";
import { allPermissions, hasPermission } from "@infraops/contracts";

Object.assign(process.env, {
  NODE_ENV: "test",
  LOCAL_AUTH_ENABLED: "true",
  PUBLIC_URL: "http://localhost:5173",
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
});

const { encryptSecret } = await import("../dist/crypto.js");
const { InfrastructureService, AccessError, ValidationError, ConnectorError, MissingEntityError } = await import("../dist/services/infrastructure-service.js");

const linuxId = randomUUID();
const windowsId = randomUUID();
const defaultRootsId = randomUUID();
const outsideId = randomUUID();
const credential = encryptSecret(JSON.stringify({ username: "fixture", password: "fixture-secret", hostFingerprint: "SHA256:fixture" }));
const serverBase = { location: "on_premise", tags: [], createdAt: new Date(0).toISOString(), credentialConfigured: true };
const linuxServer = { ...serverBase, id: linuxId, name: "Linux Demo", host: "linux.example.test", os: "linux", connector: "ssh", port: 22, fileRoots: ["/srv/demo"], credentialCiphertext: credential };
const windowsServer = { ...serverBase, id: windowsId, name: "Windows Demo", host: "windows.example.test", os: "windows", connector: "winrm", port: 5986, fileRoots: ["C:\\Shares"], credentialCiphertext: credential };
const defaultRootsServer = { ...serverBase, id: defaultRootsId, name: "Default Roots", host: "defaults.example.test", os: "linux", connector: "ssh", port: 22, fileRoots: [], credentialCiphertext: credential };
const serversById = new Map([[linuxId, linuxServer], [windowsId, windowsServer], [defaultRootsId, defaultRootsServer]]);

const userBase = { provider: "local", permissionOverrides: {} };
const reader = { ...userBase, id: randomUUID(), email: "reader@example.test", displayName: "Reader", role: "reader", allowedServerIds: [linuxId] };
const readerGranted = { ...reader, id: randomUUID(), email: "granted@example.test", displayName: "Granted", permissionOverrides: { "servers:files:read": true } };
const readerNoServers = { ...reader, id: randomUUID(), email: "noservers@example.test", displayName: "NoServers", permissionOverrides: { "servers:read": false } };
const operator = { ...userBase, id: randomUUID(), email: "operator@example.test", displayName: "Operator", role: "operator", allowedServerIds: [linuxId, defaultRootsId] };
const requester = { ...userBase, id: randomUUID(), email: "requester@example.test", displayName: "Requester", role: "admin", allowedServerIds: null };
const approver = { ...userBase, id: randomUUID(), email: "approver@example.test", displayName: "Approver", role: "admin", allowedServerIds: null };
const adminNoScope = { ...userBase, id: randomUUID(), email: "noscope@example.test", displayName: "NoScope", role: "admin", allowedServerIds: [outsideId] };
const adminAudit = { ...userBase, id: randomUUID(), email: "admin@example.test", displayName: "Admin Audit", role: "admin", allowedServerIds: null };
const users = [reader, readerGranted, readerNoServers, operator, requester, approver, adminNoScope, adminAudit];

const calls = [];
let failNextFile = false;
let failNextInventory = false;
function makeConnector(label) {
  return {
    capabilities: ["diagnostics", "files", "inventory"],
    async systemInfo() {
      return { hostname: "fixture", os: "Linux", kernel: "Linux", architecture: "x86_64", uptime: "1d", loadAverage: "0.1", cpuCount: 1, memory: "1/2 MiB" };
    },
    async listDirectory(_server, _credentials, request) {
      calls.push([label, "listDirectory", request]);
      if (failNextFile) { failNextFile = false; throw new Error("detalle privado de archivos"); }
      return { path: request.path, entries: [{ name: "app", type: "directory", size: null, modifiedAt: new Date(0).toISOString() }], truncated: false };
    },
    async readTextFile(_server, _credentials, request) {
      calls.push([label, "readTextFile", request]);
      return { path: request.path, size: 9, content: "contenido", truncated: false };
    },
    async searchFiles(_server, _credentials, request) {
      calls.push([label, "searchFiles", request]);
      return { root: request.root, pattern: request.pattern, matches: [{ path: `${request.path}/app.conf`, name: "app.conf", type: "file", size: 12, modifiedAt: null }], scanned: 2, truncated: false };
    },
    async folderUsage(_server, _credentials, request) {
      calls.push([label, "folderUsage", request]);
      return { path: request.path, bytes: 2048, humanSize: "2.0 KiB" };
    },
    async getPermissions(_server, _credentials, request) {
      calls.push([label, "getPermissions", request]);
      return { path: request.path, owner: "root", group: "root", mode: "755", acl: [] };
    },
    async listShares() {
      calls.push([label, "listShares"]);
      return label === "winrm" ? [{ name: "Equipo", path: "C:\\Shares\\Equipo", description: "Compartida", permissions: ["CONTOSO\\Equipo:Allow"] }] : [{ name: "demo", path: "/srv/demo", description: null, permissions: ["read only=yes"] }];
    },
    async createFolder(_server, _credentials, request) {
      calls.push([label, "createFolder", request]);
      if (failNextFile) { failNextFile = false; throw new Error("detalle privado de archivos"); }
      return { path: request.path, summary: "Carpeta creada" };
    },
    async writeTextFile(_server, _credentials, request) {
      calls.push([label, "writeTextFile", request]);
      if (failNextFile) { failNextFile = false; throw new Error("detalle privado de archivos"); }
      return { path: request.path, summary: "Archivo de texto escrito" };
    },
    async copyPath(_server, _credentials, request) {
      calls.push([label, "copyPath", request]);
      return { path: request.destination, summary: "Ruta copiada" };
    },
    async movePath(_server, _credentials, request) {
      calls.push([label, "movePath", request]);
      return { path: request.destination, summary: "Ruta movida" };
    },
    async deletePath(_server, _credentials, request) {
      calls.push([label, "deletePath", request]);
      return { path: request.path, summary: "Ruta eliminada" };
    },
    async createSharedFolder(_server, _credentials, request) {
      calls.push([label, "createSharedFolder", request]);
      return { path: request.path, summary: "Carpeta compartida creada" };
    },
    async setPermissions(_server, _credentials, request) {
      calls.push([label, "setPermissions", request]);
      return { path: request.path, summary: "Permisos actualizados" };
    },
    async tailLog(_server, _credentials, query) {
      calls.push([label, "tailLog", query]);
      return { source: `${query.kind}:${query.value}`, lines: ["linea"] };
    },
    async searchLogs(_server, _credentials, query) {
      calls.push([label, "searchLogs", query]);
      return { source: `${query.kind}:${query.value}`, pattern: query.pattern, matches: [{ line: 2, text: "linea match" }], truncated: false };
    },
    async logSources() {
      calls.push([label, "logSources"]);
      return label === "winrm" ? { files: [], units: [], eventLogs: ["Application", "System", "Security"] } : { files: ["/var/log/syslog"], units: ["nginx.service"], eventLogs: [] };
    },
    async listCertificates() {
      calls.push([label, "listCertificates"]);
      if (failNextInventory) { failNextInventory = false; throw new Error("detalle privado de inventario"); }
      return [{ subject: "CN=demo", issuer: "CN=demo", validFrom: new Date(0).toISOString(), validTo: new Date(1).toISOString(), daysRemaining: 30, source: "/etc/ssl/demo.crt", serialNumber: "01" }];
    },
    async listPackages(_server, _credentials, options) {
      calls.push([label, "listPackages", options]);
      return [{ name: "nginx", version: "1.24.0" }];
    },
    async pendingUpdates() {
      calls.push([label, "pendingUpdates"]);
      return [{ name: "openssl", currentVersion: "3.0.1", availableVersion: "3.0.2" }];
    },
    async listFirewallRules(_server, _credentials, limit) {
      calls.push([label, "listFirewallRules", limit]);
      return [{ name: "allow 80", action: "ALLOW", details: "80/tcp ALLOW Anywhere" }];
    },
    async listScheduledTasks(_server, _credentials, limit) {
      calls.push([label, "listScheduledTasks", limit]);
      return [{ name: "backup.timer", schedule: "daily", nextRun: null, state: "timer", source: "systemd" }];
    },
    async rebootRequired() {
      calls.push([label, "rebootRequired"]);
      return { required: true, reasons: ["Kernel update"] };
    },
    async timeSync() {
      calls.push([label, "timeSync"]);
      return { synchronized: true, configured: true, timezone: "UTC", detail: null };
    },
    async listConnections(_server, _credentials, limit) {
      calls.push([label, "listConnections", limit]);
      return [{ protocol: "tcp", localAddress: "10.0.0.5", localPort: 22, remoteAddress: "10.0.0.10", remotePort: 51000, state: "ESTAB", process: "sshd", pid: 900 }];
    },
  };
}
const sshConnector = makeConnector("ssh");
const winrmConnector = makeConnector("winrm");

const audit = [];
const fileChanges = new Map();
const actionFixture = {
  id: randomUUID(),
  serverId: linuxId,
  serverName: linuxServer.name,
  serviceName: "nginx",
  action: "restart",
  requestedBy: operator.id,
  requestedByName: operator.displayName,
  approvedBy: null,
  status: "pending",
  createdAt: new Date(0).toISOString(),
  finishedAt: null,
  result: null,
};

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function matchesFileChangeFilter(item, filter) {
  if (filter.requestedBy && item.requestedBy !== filter.requestedBy) return false;
  if (filter.allowedServerIds !== null && !filter.allowedServerIds.includes(item.serverId)) return false;
  return true;
}

const repository = {
  async getUserById(id) { return users.find((user) => user.id === id) ?? null; },
  async getServer(id) { return serversById.get(id) ?? null; },
  async listServers(scope) {
    return [...serversById.values()]
      .filter((server) => scope.allowedServerIds === null || scope.allowedServerIds.includes(server.id))
      .map(({ credentialCiphertext, ...server }) => server);
  },
  async listActions(filter) {
    if (filter.requestedBy && actionFixture.requestedBy !== filter.requestedBy) return [];
    if (filter.allowedServerIds !== null && !filter.allowedServerIds.includes(actionFixture.serverId)) return [];
    return [actionFixture];
  },
  async addAudit(actorId, eventType, targetType, targetId, details = {}) {
    const actor = users.find((user) => user.id === actorId);
    audit.push({
      id: randomUUID(), actorId, eventType, targetType: targetType ?? null, targetId: targetId ?? null,
      details, createdAt: new Date().toISOString(), email: actor?.email ?? null, displayName: actor?.displayName ?? null,
    });
  },
  async listAudit(limit = 100) {
    return audit.slice().sort((left, right) => right.createdAt.localeCompare(left.createdAt)).slice(0, limit);
  },
  async createFileChange(input) {
    const id = randomUUID();
    const requester = users.find((user) => user.id === input.requestedBy.id);
    const server = serversById.get(input.serverId);
    const item = {
      id, serverId: input.serverId, serverName: server.name, operation: input.operation,
      paramsJson: JSON.stringify(input.params), requestedBy: input.requestedBy.id,
      requestedByName: requester.displayName, approvedBy: null, status: "pending",
      createdAt: new Date().toISOString(), finishedAt: null, result: null,
    };
    fileChanges.set(id, item);
    return clone(item);
  },
  async listFileChanges(filter) {
    return [...fileChanges.values()].filter((item) => matchesFileChangeFilter(item, filter)).map(clone);
  },
  async getFileChange(id, filter) {
    const item = fileChanges.get(id);
    return item && matchesFileChangeFilter(item, filter) ? clone(item) : null;
  },
  async decideFileChange(id, actor, decision) {
    const item = fileChanges.get(id);
    if (!item || item.status !== "pending" || item.requestedBy === actor.id) return null;
    if (actor.allowedServerIds !== null && !actor.allowedServerIds.includes(item.serverId)) return null;
    item.status = decision;
    item.approvedBy = actor.id;
    if (decision === "rejected") item.finishedAt = new Date().toISOString();
    return clone(item);
  },
  async finishFileChange(id, status, result) {
    const item = fileChanges.get(id);
    if (!item || item.status !== "approved") return;
    item.status = status;
    item.result = result;
    item.finishedAt = new Date().toISOString();
  },
};

const service = new InfrastructureService(repository, { ssh: sshConnector, winrm: winrmConnector });

test("contratos: permisos de archivos, recursos compartidos e inventario", () => {
  for (const permission of ["servers:files:read", "servers:files:write", "servers:shares:manage", "servers:inventory:read"]) {
    assert.ok(allPermissions.includes(permission), permission);
  }
  assert.equal(hasPermission("admin", {}, "servers:files:write"), true);
  assert.equal(hasPermission("admin", {}, "servers:shares:manage"), true);
  assert.equal(hasPermission("operator", {}, "servers:files:read"), true);
  assert.equal(hasPermission("operator", {}, "servers:inventory:read"), true);
  assert.equal(hasPermission("operator", {}, "servers:files:write"), false);
  assert.equal(hasPermission("reader", {}, "servers:files:read"), false);
  assert.equal(hasPermission("reader", { "servers:files:read": true }, "servers:files:read"), true);
});

test("archivos: lectura acotada a raíces, bloqueo de sensibles, permisos y auditoría", async () => {
  const before = calls.length;
  await assert.rejects(service.listDirectory(reader, linuxId, { path: "/srv/demo" }), AccessError);
  assert.equal(calls.length, before);

  const listing = await service.listDirectory(operator, linuxId, { path: "/srv/demo/app" });
  assert.equal(listing.entries[0].name, "app");
  assert.deepEqual(calls.at(-1), ["ssh", "listDirectory", { root: "/srv/demo", path: "/srv/demo/app", limit: 100 }]);
  await assert.rejects(service.listDirectory(operator, linuxId, { path: "/etc/passwd" }), ValidationError);
  await assert.rejects(service.listDirectory(operator, linuxId, { path: "/srv/demo/../etc/passwd" }), ValidationError);
  assert.equal((await service.listDirectory(operator, defaultRootsId, { path: "/etc/nginx" })).path, "/etc/nginx");
  await assert.rejects(service.listDirectory(operator, defaultRootsId, { path: "/etc/passwd" }), ValidationError);

  const read = await service.readTextFile(readerGranted, linuxId, { path: "/srv/demo/app/config.json" });
  assert.equal(read.content, "contenido");
  await assert.rejects(service.readTextFile(operator, linuxId, { path: "/srv/demo/app/.env" }), ValidationError);
  await assert.rejects(service.readTextFile(operator, linuxId, { path: "/srv/demo/app/private.key" }), ValidationError);
  await assert.rejects(service.readTextFile(operator, linuxId, { path: "/srv/demo" }), ValidationError);

  const search = await service.searchFiles(operator, linuxId, { path: "/srv/demo", pattern: "confidencial", limit: 10 });
  assert.equal(search.matches[0].name, "app.conf");
  assert.deepEqual(calls.at(-1), ["ssh", "searchFiles", { root: "/srv/demo", path: "/srv/demo", pattern: "confidencial", maxResults: 10 }]);

  assert.equal((await service.folderUsage(operator, linuxId, { path: "/srv/demo" })).bytes, 2048);
  assert.equal((await service.getPermissions(operator, linuxId, { path: "/srv/demo/app" })).mode, "755");
  assert.equal((await service.listShares(operator, linuxId))[0].name, "demo");
  assert.equal((await service.listShares(requester, windowsId))[0].name, "Equipo");

  const filesAudit = audit.filter((event) => event.eventType === "server.files.operation");
  assert.ok(filesAudit.some((event) => event.details.operation === "files.list" && event.details.path === "/srv/demo/app"));
  assert.ok(filesAudit.some((event) => event.details.operation === "files.read"));
  assert.ok(filesAudit.every((event) => typeof event.details.durationMs === "number"));
  assert.doesNotMatch(JSON.stringify(filesAudit), /fixture-secret|confidencial|contenido/);

  failNextFile = true;
  await assert.rejects(service.listDirectory(operator, linuxId, { path: "/srv/demo" }), (error) => {
    assert.ok(error instanceof ConnectorError);
    assert.match(error.message, /No se pudo completar la operación de archivos/);
    assert.doesNotMatch(error.message, /detalle privado/);
    return true;
  });
  assert.ok(audit.some((event) => event.eventType === "server.files.failed" && event.details.operation === "files.list"));
});

test("cambios de archivos: solicitud, aprobación por otra persona, rechazo y ejecución", async () => {
  await assert.rejects(service.createFolder(operator, linuxId, { path: "/srv/demo/nueva" }), AccessError);
  assert.ok(audit.some((event) => event.eventType === "file.change.denied" && event.details.operation === "create_folder"));

  await assert.rejects(service.createFolder(requester, linuxId, { path: "/srv/demo" }), ValidationError);
  await assert.rejects(service.createFolder(requester, linuxId, { path: "/etc/passwd" }), ValidationError);

  const beforeCalls = calls.length;
  const pending = await service.createFolder(requester, linuxId, { path: "/srv/demo/nueva" });
  assert.equal(pending.status, "pending");
  assert.equal(calls.length, beforeCalls);
  assert.ok(audit.some((event) => event.eventType === "file.change.requested" && event.targetId === pending.id));

  await assert.rejects(service.decideFileChange(requester, pending.id, true), AccessError);
  await assert.rejects(service.decideFileChange(adminNoScope, pending.id, true), MissingEntityError);
  assert.equal(calls.length, beforeCalls);

  const visible = await service.listFileChanges(approver);
  assert.ok(visible.some((item) => item.id === pending.id));
  const approved = await service.decideFileChange(approver, pending.id, true);
  assert.equal(approved.status, "succeeded");
  assert.equal(approved.result, "Carpeta creada");
  assert.deepEqual(calls.at(-1), ["ssh", "createFolder", { root: "/srv/demo", path: "/srv/demo/nueva" }]);
  assert.ok(audit.some((event) => event.eventType === "file.change.succeeded" && event.targetId === pending.id));

  const rejectedRequest = await service.createFolder(requester, linuxId, { path: "/srv/demo/rechazada" });
  const countBeforeReject = calls.length;
  const rejected = await service.decideFileChange(approver, rejectedRequest.id, false);
  assert.equal(rejected.status, "rejected");
  assert.equal(calls.length, countBeforeReject);
  assert.ok(audit.some((event) => event.eventType === "file.change.rejected" && event.targetId === rejectedRequest.id));
});

test("cambios de archivos: escribir texto, copiar, mover y eliminar dentro de raíces permitidas", async () => {
  await assert.rejects(service.writeTextFile(requester, linuxId, { path: "/etc/passwd", content: "x" }), ValidationError);
  await assert.rejects(service.writeTextFile(requester, linuxId, { path: "/srv/demo/app.conf", content: "x", destination: "/srv/demo/otro" }), ValidationError);
  await assert.rejects(service.writeTextFile(requester, linuxId, { path: "/srv/demo/app.conf" }), ValidationError);
  await assert.rejects(service.copyPath(requester, linuxId, { path: "/srv/demo/a", destination: "/etc/b" }), ValidationError);
  await assert.rejects(service.copyPath(requester, windowsId, { path: "C:\\Shares\\a", destination: "C:\\Shares\\..\\b" }), ValidationError);
  await assert.rejects(service.movePath(requester, linuxId, { path: "/srv/demo/a", destination: "/srv/demo/a" }), ValidationError);
  await assert.rejects(service.deletePath(requester, linuxId, { path: "/srv/demo", recursive: true }), ValidationError);
  await assert.rejects(service.deletePath(requester, linuxId, { path: "/srv/demo/a", content: "x" }), ValidationError);

  const writeRequest = await service.writeTextFile(requester, linuxId, { path: "/srv/demo/app.conf", content: "clave=valor\n", overwrite: true });
  assert.equal(writeRequest.operation, "write_text_file");
  const written = await service.decideFileChange(approver, writeRequest.id, true);
  assert.equal(written.status, "succeeded");
  assert.deepEqual(calls.at(-1), ["ssh", "writeTextFile", { root: "/srv/demo", path: "/srv/demo/app.conf", content: "clave=valor\n", overwrite: true }]);

  const copyRequest = await service.copyPath(requester, windowsId, { path: "C:\\Shares\\a.txt", destination: "C:\\Shares\\b.txt", overwrite: true });
  assert.equal(copyRequest.operation, "copy_path");
  assert.equal((await service.decideFileChange(approver, copyRequest.id, true)).status, "succeeded");
  assert.deepEqual(calls.at(-1), ["winrm", "copyPath", { root: "C:\\Shares", path: "C:\\Shares\\a.txt", destination: "C:\\Shares\\b.txt", overwrite: true }]);

  const moveRequest = await service.movePath(requester, linuxId, { path: "/srv/demo/a", destination: "/srv/demo/archivo" });
  assert.equal(moveRequest.operation, "move_path");
  assert.equal((await service.decideFileChange(approver, moveRequest.id, true)).status, "succeeded");
  assert.deepEqual(calls.at(-1), ["ssh", "movePath", { root: "/srv/demo", path: "/srv/demo/a", destination: "/srv/demo/archivo", overwrite: false }]);

  const deleteRequest = await service.deletePath(requester, windowsId, { path: "C:\\Shares\\obsoleto", recursive: true });
  assert.equal(deleteRequest.operation, "delete_path");
  assert.equal((await service.decideFileChange(approver, deleteRequest.id, true)).status, "succeeded");
  assert.deepEqual(calls.at(-1), ["winrm", "deletePath", { root: "C:\\Shares", path: "C:\\Shares\\obsoleto", recursive: true }]);

  failNextFile = true;
  const failedWriteRequest = await service.writeTextFile(requester, linuxId, { path: "/srv/demo/falla.conf", content: "x" });
  const failedWrite = await service.decideFileChange(approver, failedWriteRequest.id, true);
  assert.equal(failedWrite.status, "failed");
  assert.doesNotMatch(JSON.stringify(failedWrite), /detalle privado/);
});

test("cambios de archivos: validación por sistema operativo, permisos y fallo saneado", async () => {
  await assert.rejects(service.createSharedFolder(requester, linuxId, { path: "/srv/demo/share", shareName: "demo" }), ValidationError);
  await assert.rejects(service.createSharedFolder(requester, windowsId, { path: "C:\\Shares\\Equipo" }), ValidationError);
  await assert.rejects(service.createSharedFolder(requester, windowsId, { path: "C:\\Shares\\..\\Windows", shareName: "Equipo", principal: "CONTOSO\\Equipo" }), ValidationError);

  const sharedRequest = await service.createSharedFolder(requester, windowsId, {
    path: "C:\\Shares\\Equipo", shareName: "Equipo", principal: "CONTOSO\\Equipo", access: "modify",
  });
  const sharedDone = await service.decideFileChange(approver, sharedRequest.id, true);
  assert.equal(sharedDone.status, "succeeded");
  assert.deepEqual(calls.at(-1), ["winrm", "createSharedFolder", { root: "C:\\Shares", path: "C:\\Shares\\Equipo", shareName: "Equipo", principal: "CONTOSO\\Equipo", access: "modify" }]);

  const linuxShareRequest = await service.createSharedFolder(requester, linuxId, { path: "/srv/demo/share", group: "www-data", mode: "0750" });
  assert.equal((await service.decideFileChange(approver, linuxShareRequest.id, true)).status, "succeeded");
  assert.deepEqual(calls.at(-1), ["ssh", "createSharedFolder", { root: "/srv/demo", path: "/srv/demo/share", group: "www-data", mode: "0750" }]);

  await assert.rejects(service.setPermissions(requester, linuxId, { path: "/srv/demo/app", acl: [{ principal: "root", rights: "read", access: "allow" }] }), ValidationError);
  await assert.rejects(service.setPermissions(requester, windowsId, { path: "C:\\Shares\\Equipo", mode: "0755" }), ValidationError);
  await assert.rejects(service.setPermissions(requester, linuxId, { path: "/srv/demo/app" }), ValidationError);

  const linuxPermissions = await service.setPermissions(requester, linuxId, { path: "/srv/demo/app", mode: "750", owner: "root", group: "www-data", recursive: true });
  assert.equal((await service.decideFileChange(approver, linuxPermissions.id, true)).status, "succeeded");
  assert.deepEqual(calls.at(-1), ["ssh", "setPermissions", { root: "/srv/demo", path: "/srv/demo/app", mode: "750", owner: "root", group: "www-data", recursive: true }]);

  const windowsPermissions = await service.setPermissions(requester, windowsId, {
    path: "C:\\Shares\\Equipo", owner: "Administrators",
    acl: [{ principal: "BUILTIN\\Users", rights: "read", access: "allow" }], recursive: false,
  });
  assert.equal((await service.decideFileChange(approver, windowsPermissions.id, true)).status, "succeeded");
  assert.deepEqual(calls.at(-1), ["winrm", "setPermissions", { root: "C:\\Shares", path: "C:\\Shares\\Equipo", owner: "Administrators", acl: [{ principal: "BUILTIN\\Users", rights: "read", access: "allow" }], recursive: false }]);

  failNextFile = true;
  const failedRequest = await service.createFolder(requester, linuxId, { path: "/srv/demo/falla" });
  const failed = await service.decideFileChange(approver, failedRequest.id, true);
  assert.equal(failed.status, "failed");
  assert.equal(failed.result, "No se pudo completar la operación");
  assert.ok(audit.some((event) => event.eventType === "file.change.failed" && event.targetId === failedRequest.id));
  assert.doesNotMatch(JSON.stringify(failed), /detalle privado/);
});

test("logs: búsqueda, fuentes permitidas y filtros de tail_log", async () => {
  const found = await service.searchLogs(operator, linuxId, { unit: "nginx", pattern: "secretterm", lines: 100, maxMatches: 5, level: "warning", since: "2026-12-26T00:00:00Z" });
  assert.equal(found.matches[0].line, 2);
  assert.deepEqual(calls.at(-1), ["ssh", "searchLogs", { kind: "unit", value: "nginx", pattern: "secretterm", lines: 100, maxMatches: 5, level: "warning", since: "2026-12-26T00:00:00Z" }]);
  const searchAudit = audit.filter((event) => event.eventType === "server.diagnostic.operation" && event.details.operation === "logs.search");
  assert.equal(searchAudit.at(-1).details.patternLength, "secretterm".length);
  assert.doesNotMatch(JSON.stringify(searchAudit), /secretterm/);

  await assert.rejects(service.searchLogs(operator, linuxId, { path: "/var/log/syslog", pattern: "x", level: "error" }), ValidationError);
  await assert.rejects(service.searchLogs(operator, linuxId, { path: "/etc/passwd", pattern: "x" }), ValidationError);
  await assert.rejects(service.searchLogs(operator, linuxId, { unit: "nginx" }), ValidationError);

  const sources = await service.logSources(operator, linuxId);
  assert.deepEqual(sources.files, ["/var/log/syslog"]);
  const windowsSources = await service.logSources(requester, windowsId);
  assert.deepEqual(windowsSources.eventLogs, ["Application", "System", "Security"]);

  const tail = await service.tailLog(operator, linuxId, { unit: "nginx", lines: 10, level: "error", since: "2026-12-26T00:00:00Z" });
  assert.equal(tail.source, "unit:nginx");
  assert.deepEqual(calls.at(-1), ["ssh", "tailLog", { kind: "unit", value: "nginx", lines: 10, level: "error", since: "2026-12-26T00:00:00Z" }]);
  await assert.rejects(service.tailLog(operator, linuxId, { path: "/var/log/syslog", level: "error" }), ValidationError);
  await assert.rejects(service.tailLog(operator, linuxId, { unit: "nginx", since: "ayer" }), ValidationError);
});

test("inventario: permisos, alcance, operaciones y fallo saneado", async () => {
  const before = calls.length;
  await assert.rejects(service.listCertificates(reader, linuxId), AccessError);
  assert.equal(calls.length, before);

  assert.equal((await service.listCertificates(operator, linuxId))[0].source, "/etc/ssl/demo.crt");
  assert.equal((await service.listPackages(operator, linuxId, { filter: "ng", limit: 10 }))[0].name, "nginx");
  assert.deepEqual(calls.at(-1), ["ssh", "listPackages", { filter: "ng", limit: 10 }]);
  assert.equal((await service.pendingUpdates(operator, linuxId))[0].name, "openssl");
  assert.equal((await service.listFirewallRules(operator, linuxId, { limit: 5 }))[0].action, "ALLOW");
  assert.equal((await service.listScheduledTasks(operator, linuxId, { limit: 5 }))[0].name, "backup.timer");
  assert.equal((await service.rebootRequired(operator, linuxId)).required, true);
  assert.equal((await service.timeSync(operator, linuxId)).synchronized, true);
  assert.equal((await service.listConnections(operator, linuxId, { limit: 15 }))[0].localPort, 22);
  assert.deepEqual(calls.slice(-1)[0], ["ssh", "listConnections", 15]);

  const inventoryAudit = audit.filter((event) => event.eventType === "server.inventory.operation");
  assert.ok(inventoryAudit.some((event) => event.details.operation === "certificates.list"));
  assert.ok(inventoryAudit.some((event) => event.details.operation === "packages.list" && event.details.filterApplied === true));
  assert.ok(inventoryAudit.every((event) => typeof event.details.durationMs === "number"));

  failNextInventory = true;
  await assert.rejects(service.listCertificates(operator, linuxId), (error) => {
    assert.ok(error instanceof ConnectorError);
    assert.match(error.message, /No se pudo completar la operación de inventario/);
    assert.doesNotMatch(error.message, /detalle privado/);
    return true;
  });
  assert.ok(audit.some((event) => event.eventType === "server.inventory.failed" && event.details.operation === "certificates.list"));
});

test("auditoría: búsqueda con filtros y resumen según permisos", async () => {
  audit.push({
    id: randomUUID(), actorId: adminAudit.id, eventType: "role.permission.updated", targetType: "role", targetId: "reader",
    details: { permission: "audit:read", enabled: true }, createdAt: new Date().toISOString(),
    email: adminAudit.email, displayName: adminAudit.displayName,
  });
  audit.push({
    id: randomUUID(), actorId: operator.id, eventType: "server.files.operation", targetType: "server", targetId: linuxId,
    details: { operation: "files.list" }, createdAt: "2026-12-25T10:00:00.000Z",
    email: operator.email, displayName: operator.displayName,
  });
  await assert.rejects(service.searchAudit(operator, { eventType: "role.permission.updated" }), AccessError);
  const found = await service.searchAudit(adminAudit, { eventType: "role.permission.updated", actor: "admin@example.test", limit: 10 });
  assert.equal(found.length, 1);
  assert.equal(JSON.parse(found[0].detailsJson).permission, "audit:read");
  assert.ok(audit.some((event) => event.eventType === "audit.searched" && event.actorId === adminAudit.id));
  await assert.rejects(service.searchAudit(adminAudit, { from: "no-es-fecha" }), ValidationError);

  const overview = await service.overview(operator);
  assert.deepEqual(overview.servers.map((server) => server.id).sort(), [defaultRootsId, linuxId].sort());
  assert.equal(overview.counts.actions, 1);
  assert.equal(overview.counts.pendingActions, 1);
  const noServers = await service.overview(readerNoServers);
  assert.equal(noServers.servers, null);
  assert.equal(noServers.counts.servers, null);
});

test("páginas web: rutas permitidas y publicación cross-platform dentro de raíces", async () => {
  const linuxRoots = await service.listWebRoots(operator, linuxId);
  assert.deepEqual(linuxRoots.roots, ["/srv/demo"]);
  assert.equal(linuxRoots.separator, "/");
  assert.equal(linuxRoots.usesDefaults, false);
  const windowsRoots = await service.listWebRoots(requester, windowsId);
  assert.deepEqual(windowsRoots.roots, ["C:\\Shares"]);
  assert.equal(windowsRoots.separator, "\\");
  const defaultRoots = await service.listWebRoots(operator, defaultRootsId);
  assert.ok(defaultRoots.roots.includes("/var/www"));
  assert.equal(defaultRoots.usesDefaults, true);
  await assert.rejects(service.listWebRoots(reader, linuxId), AccessError);

  const html = "<!doctype html><html><body>hola página</body></html>";
  await assert.rejects(service.createWebPage(operator, linuxId, { directory: "/srv/demo/sitio", html }), AccessError);

  const beforeLinux = calls.length;
  const linuxPage = await service.createWebPage(requester, linuxId, { directory: "/srv/demo/sitio", html });
  assert.equal(linuxPage.root, "/srv/demo");
  assert.equal(linuxPage.directory, "/srv/demo/sitio");
  assert.equal(linuxPage.fileName, "index.html");
  assert.equal(linuxPage.path, "/srv/demo/sitio/index.html");
  assert.equal(linuxPage.bytesWritten, Buffer.byteLength(html, "utf8"));
  assert.equal(linuxPage.deployed, true);
  assert.deepEqual(calls.slice(beforeLinux), [
    ["ssh", "createFolder", { root: "/srv/demo", path: "/srv/demo/sitio" }],
    ["ssh", "writeTextFile", { root: "/srv/demo", path: "/srv/demo/sitio/index.html", content: html, overwrite: true }],
  ]);

  const beforeWindows = calls.length;
  const windowsPage = await service.createWebPage(requester, windowsId, {
    directory: "C:\\Shares\\sitio",
    fileName: "pagina.html",
    html,
    overwrite: false,
  });
  assert.equal(windowsPage.root, "C:\\Shares");
  assert.equal(windowsPage.path, "C:\\Shares\\sitio\\pagina.html");
  assert.deepEqual(calls.slice(beforeWindows), [
    ["winrm", "createFolder", { root: "C:\\Shares", path: "C:\\Shares\\sitio" }],
    ["winrm", "writeTextFile", { root: "C:\\Shares", path: "C:\\Shares\\sitio\\pagina.html", content: html, overwrite: false }],
  ]);

  const beforeRoot = calls.length;
  const rootPage = await service.createWebPage(requester, linuxId, { directory: "/srv/demo", html });
  assert.equal(rootPage.path, "/srv/demo/index.html");
  assert.deepEqual(calls.slice(beforeRoot).map((call) => call[1]), ["writeTextFile"]);

  await assert.rejects(service.createWebPage(requester, linuxId, { directory: "/etc", html }), ValidationError);
  await assert.rejects(service.createWebPage(requester, linuxId, { directory: "/srv/demo", fileName: "../x.html", html }), ValidationError);
  await assert.rejects(service.createWebPage(requester, linuxId, { directory: "/srv/demo", fileName: "script.js", html }), ValidationError);
  await assert.rejects(service.createWebPage(requester, linuxId, { directory: "/srv/demo", html: "<h1>incompleto</h1>" }), ValidationError);
  assert.ok(audit.some((event) => event.eventType === "server.files.operation" && event.details.operation === "files.web_page" && event.details.directory === "/srv/demo/sitio"));
  assert.doesNotMatch(JSON.stringify(audit.filter((event) => event.details?.operation === "files.web_page")), /hola página/);
});
