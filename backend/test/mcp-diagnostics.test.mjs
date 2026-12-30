import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { test } from "node:test";
import session from "express-session";
import { allPermissions, hasPermission } from "@infraops/contracts";

Object.assign(process.env, {
  NODE_ENV: "test",
  LOCAL_AUTH_ENABLED: "true",
  PUBLIC_URL: "http://localhost:5173",
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
});

const { createApp } = await import("../dist/app.js");
const { encryptSecret } = await import("../dist/crypto.js");
const { InfrastructureService, AccessError, ValidationError, ConnectorError } = await import("../dist/services/infrastructure-service.js");

const serverId = randomUUID();
const outsideServerId = randomUUID();
const windowsServerId = randomUUID();
const credentials = { username: "fixture", password: "fixture-secret", hostFingerprint: "SHA256:fixture" };
const linuxServer = {
  id: serverId,
  name: "linux-fixture",
  host: "fixture.example.test",
  os: "linux",
  connector: "ssh",
  port: 22,
  location: "on_premise",
  tags: [],
  createdAt: new Date(0).toISOString(),
  credentialCiphertext: encryptSecret(JSON.stringify(credentials)),
};
const windowsServer = {
  ...linuxServer,
  id: windowsServerId,
  name: "windows-fixture",
  os: "windows",
  connector: "winrm",
  port: 5986,
  credentialCiphertext: encryptSecret(JSON.stringify({ username: "fixture", password: "fixture-secret" })),
};
const baseUser = { provider: "local", displayName: "Fixture", permissionOverrides: {} };
const reader = { ...baseUser, id: randomUUID(), email: "reader@example.test", role: "reader", allowedServerIds: [serverId] };
const operator = { ...baseUser, id: randomUUID(), email: "operator@example.test", role: "operator", allowedServerIds: [serverId] };
const operatorDenied = { ...operator, id: randomUUID(), email: "denied@example.test", permissionOverrides: { "servers:diagnostics:read": false } };
const scopedOperator = { ...operator, id: randomUUID(), email: "scoped@example.test", allowedServerIds: [outsideServerId] };
const readerGranted = { ...reader, id: randomUUID(), email: "granted@example.test", permissionOverrides: { "servers:diagnostics:read": true } };
const admin = { ...baseUser, id: randomUUID(), email: "admin@example.test", role: "admin", allowedServerIds: null };
const users = [reader, operator, operatorDenied, scopedOperator, readerGranted, admin];

const calls = [];
const audit = [];
let failNext = false;
const sshConnector = {
  capabilities: ["diagnostics"],
  async systemInfo() {
    calls.push(["ssh", "systemInfo"]);
    return { hostname: "linux-fixture", os: "Ubuntu", kernel: "Linux", architecture: "x86_64", uptime: "1d", loadAverage: "0.1", cpuCount: 2, memory: "512/1024 MiB" };
  },
  async listeningPorts() {
    calls.push(["ssh", "listeningPorts"]);
    if (failNext) { failNext = false; throw new Error("detalle privado del conector"); }
    return [{ protocol: "tcp", address: "0.0.0.0", port: 3000, process: "node", pid: 4321 }];
  },
  async processByPort(_server, _credentials, port) {
    calls.push(["ssh", "processByPort", port]);
    return { port, protocol: "tcp", address: "0.0.0.0", process: "node", pid: 4321, user: "deploy", command: "node server.js", workingDirectory: "/opt/app" };
  },
  async listProcesses(_server, _credentials, options) {
    calls.push(["ssh", "listProcesses", options]);
    return [{ user: "deploy", pid: 4321, cpuPercent: 12.5, memoryPercent: 4, memoryMb: 625, name: "node", command: "node server.js" }];
  },
  async diskUsage() {
    calls.push(["ssh", "diskUsage"]);
    if (failNext) { failNext = false; throw new Error("detalle privado del conector"); }
    return [{ filesystem: "/dev/sda1", mountPoint: "/", size: "50G", used: "20G", available: "28G", usePercent: "42%" }];
  },
  async tailLog(_server, _credentials, query) {
    calls.push(["ssh", "tailLog", query]);
    return { source: `${query.kind}:${query.value}`, lines: ["linea de prueba"] };
  },
  async systemUsers() {
    calls.push(["ssh", "systemUsers"]);
    return { users: [{ username: "root", uid: 0, home: "/root", shell: "/bin/bash", enabled: null, description: null }], groups: [{ name: "root", gid: 0 }] };
  },
  async networkInfo() {
    calls.push(["ssh", "networkInfo"]);
    return { interfaces: [{ name: "eth0", family: "ipv4", address: "10.0.0.5/24" }], routes: ["default via 10.0.0.1 dev eth0"], dnsServers: ["1.1.1.1"] };
  },
};
const winrmConnector = {
  capabilities: ["diagnostics"],
  async systemInfo() {
    calls.push(["winrm", "systemInfo"]);
    return { hostname: "windows-fixture", os: "Windows", kernel: "10.0", architecture: "64-bit", uptime: "1d", loadAverage: "5%", cpuCount: 2, memory: "1/2 GiB" };
  },
  async tailLog(_server, _credentials, query) {
    calls.push(["winrm", "tailLog", query]);
    return { source: `eventlog:${query.value}`, lines: ["evento de prueba"] };
  },
};
const repository = {
  async getUserById(id) { return users.find((user) => user.id === id) ?? null; },
  async getServer(id) { return [linuxServer, windowsServer].find((server) => server.id === id) ?? null; },
  async addAudit(actorId, event, targetType, targetId, details) { audit.push({ actorId, event, targetType, targetId, details }); },
};
const service = new InfrastructureService(repository, { ssh: sshConnector, winrm: winrmConnector });

function tokenFor(user) {
  const token = `io_${randomBytes(32).toString("base64url")}`;
  const hash = createHash("sha256").update(token).digest("hex");
  return { token, hash, user };
}

test("contratos: servidores con permiso de diagnóstico por defecto y excepción de usuario", () => {
  assert.ok(allPermissions.includes("servers:diagnostics:read"));
  assert.equal(hasPermission("root", {}, "servers:diagnostics:read"), true);
  assert.equal(hasPermission("admin", {}, "servers:diagnostics:read"), true);
  assert.equal(hasPermission("operator", {}, "servers:diagnostics:read"), true);
  assert.equal(hasPermission("reader", {}, "servers:diagnostics:read"), false);
  assert.equal(hasPermission("reader", { "servers:diagnostics:read": true }, "servers:diagnostics:read"), true);
  assert.equal(hasPermission("operator", { "servers:diagnostics:read": false }, "servers:diagnostics:read"), false);
});

test("diagnóstico: exige permiso y alcance antes de conectar, y audita éxito y denegación", async () => {
  const before = calls.length;
  await assert.rejects(service.systemInfo(reader, serverId), AccessError);
  await assert.rejects(service.systemInfo(operatorDenied, serverId), AccessError);
  await assert.rejects(service.systemInfo(scopedOperator, serverId), AccessError);
  assert.equal(calls.length, before);

  const info = await service.systemInfo(operator, serverId);
  assert.equal(info.hostname, "linux-fixture");
  const ports = await service.listeningPorts(readerGranted, serverId);
  assert.equal(ports[0].port, 3000);
  assert.equal(calls.at(-1)[0], "ssh");

  const succeeded = audit.filter((event) => event.event === "server.diagnostic.operation");
  assert.ok(succeeded.some((event) => event.details.operation === "system.info" && event.details.outcome === "succeeded" && event.details.connector === "ssh"));
  assert.ok(succeeded.every((event) => typeof event.details.durationMs === "number"));
  const denied = audit.filter((event) => event.event === "server.diagnostic.denied");
  assert.equal(denied.length, 3);
  assert.doesNotMatch(JSON.stringify(audit), /fixture-secret|node server\.js|linux-fixture|Ubuntu/);
});

test("diagnóstico: valida parámetros y registra solo metadatos acotados", async () => {
  const before = calls.length;
  await assert.rejects(service.findPort(operator, serverId, 0), ValidationError);
  await assert.rejects(service.findPort(operator, serverId, "3000; id"), ValidationError);
  await assert.rejects(service.listProcesses(operator, serverId, { limit: 101 }), ValidationError);
  await assert.rejects(service.listProcesses(operator, serverId, { sortBy: "disk" }), ValidationError);
  await assert.rejects(service.listProcesses(operator, serverId, { filter: "bad\nline" }), ValidationError);
  assert.equal(calls.length, before);

  const found = await service.findPort(operator, serverId, 3000);
  assert.equal(found.pid, 4321);
  assert.deepEqual(calls.at(-1), ["ssh", "processByPort", 3000]);
  const processList = await service.listProcesses(operator, serverId, { sortBy: "memory", limit: 2, filter: "node" });
  assert.equal(processList[0].pid, 4321);
  assert.deepEqual(calls.at(-1), ["ssh", "listProcesses", { sortBy: "memory", limit: 2, filter: "node" }]);

  const portAudit = audit.find((event) => event.details.operation === "port.process" && event.details.outcome === "succeeded");
  assert.equal(portAudit.details.port, 3000);
  const processAudit = audit.find((event) => event.details.operation === "processes.list" && event.details.outcome === "succeeded");
  assert.equal(processAudit.details.sortBy, "memory");
  assert.equal(processAudit.details.limit, 2);
  assert.equal(processAudit.details.filterApplied, true);
  assert.doesNotMatch(JSON.stringify(audit), /"filter":"node"/);
});

test("diagnóstico: logs solo desde orígenes permitidos y errores del conector saneados", async () => {
  await assert.rejects(service.tailLog(operator, serverId, {}), ValidationError);
  await assert.rejects(service.tailLog(operator, serverId, { unit: "nginx", path: "/var/log/syslog" }), ValidationError);
  await assert.rejects(service.tailLog(operator, serverId, { path: "/etc/passwd" }), ValidationError);
  await assert.rejects(service.tailLog(operator, serverId, { path: "/var/log/../etc/passwd" }), ValidationError);
  await assert.rejects(service.tailLog(operator, serverId, { unit: "nginx; id" }), ValidationError);
  await assert.rejects(service.tailLog(operator, serverId, { lines: 201, unit: "nginx" }), ValidationError);
  await assert.rejects(service.tailLog(operator, serverId, { logName: "System" }), ValidationError);
  await assert.rejects(service.tailLog(admin, windowsServerId, { path: "/var/log/syslog" }), ValidationError);
  await assert.rejects(service.tailLog(admin, windowsServerId, { logName: "Setup" }), ValidationError);

  const unitLog = await service.tailLog(operator, serverId, { unit: "nginx", lines: 20 });
  assert.equal(unitLog.source, "unit:nginx");
  assert.deepEqual(calls.at(-1), ["ssh", "tailLog", { kind: "unit", value: "nginx", lines: 20 }]);
  const fileLog = await service.tailLog(operator, serverId, { path: "/var/log/nginx/error.log", lines: 5 });
  assert.equal(fileLog.source, "file:/var/log/nginx/error.log");
  const eventLog = await service.tailLog(admin, windowsServerId, { logName: "system", lines: 5 });
  assert.equal(eventLog.source, "eventlog:System");
  assert.deepEqual(calls.at(-1), ["winrm", "tailLog", { kind: "eventlog", value: "System", lines: 5 }]);

  failNext = true;
  await assert.rejects(service.diskUsage(operator, serverId), (error) => {
    assert.ok(error instanceof ConnectorError);
    assert.match(error.message, /No se pudo completar la operación de diagnóstico/);
    assert.doesNotMatch(error.message, /detalle privado/);
    return true;
  });
  const failed = audit.filter((event) => event.event === "server.diagnostic.failed");
  assert.ok(failed.length >= 1);
  assert.equal(failed.at(-1).details.operation, "disk.usage");
  assert.doesNotMatch(JSON.stringify(failed), /detalle privado/);
});

test("MCP: registra las herramientas de diagnóstico y aplica permisos antes de conectar", async () => {
  const operatorToken = tokenFor(operator);
  const readerToken = tokenFor(reader);
  const tokens = new Map([[operatorToken.hash, operatorToken.user], [readerToken.hash, readerToken.user]]);
  const mcpRepository = {
    ...repository,
    async verifyApiToken(hash) { return tokens.get(hash) ?? null; },
  };
  const app = createApp({ repository: mcpRepository, registry: { ssh: sshConnector, winrm: winrmConnector }, sessionStore: new session.MemoryStore() });
  const server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = `http://127.0.0.1:${server.address().port}`;
  const rpc = async (token, body) => {
    const response = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${token}` },
      body: JSON.stringify(body),
    });
    return { status: response.status, json: await response.json() };
  };
  try {
    const tools = await rpc(operatorToken.token, { jsonrpc: "2.0", id: 1, method: "tools/list" });
    assert.equal(tools.status, 200);
    const names = tools.json.result.tools.map((tool) => tool.name);
    for (const name of [
      "servers.system_info",
      "servers.listening_ports",
      "servers.find_port",
      "servers.list_processes",
      "servers.disk_usage",
      "servers.tail_log",
      "servers.search_logs",
      "servers.log_sources",
      "servers.list_system_users",
      "servers.network_info",
      "servers.list_directory",
      "servers.read_text",
      "servers.search_files",
      "servers.get_permissions",
      "servers.list_shares",
      "servers.create_folder",
      "servers.create_shared_folder",
      "servers.set_permissions",
      "servers.list_certificates",
      "servers.list_packages",
      "servers.pending_updates",
      "servers.linux_ssh_config",
      "servers.linux_web_inventory",
      "servers.linux_system_inventory",
      "servers.linux_security_inventory",
      "servers.linux_quota_inventory",
      "servers.linux_shares_inventory",
      "servers.linux_storage_inventory",
      "servers.linux_network_inventory",
      "servers.linux_log_inventory",
      "servers.linux_backup_inventory",
      "servers.linux_hardening_inventory",
      "servers.linux_app_services_inventory",
      "servers.linux_tls_inventory",
      "servers.web_deploy_plan",
      "servers.list_firewall_rules",
      "servers.list_scheduled_tasks",
      "servers.reboot_required",
      "servers.time_sync",
      "servers.list_connections",
      "audit.search",
      "infra.overview",
    ]) {
      assert.ok(names.includes(name), `Falta herramienta ${name}`);
    }

    const allowed = await rpc(operatorToken.token, {
      jsonrpc: "2.0", id: 2, method: "tools/call",
      params: { name: "servers.find_port", arguments: { serverId, port: 3000 } },
    });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.json.result.isError, undefined);
    assert.equal(JSON.parse(allowed.json.result.content[0].text).pid, 4321);

    const callCount = calls.length;
    const denied = await rpc(readerToken.token, {
      jsonrpc: "2.0", id: 3, method: "tools/call",
      params: { name: "servers.system_info", arguments: { serverId } },
    });
    assert.equal(denied.status, 200);
    assert.equal(denied.json.result.isError, true);
    assert.match(denied.json.result.content[0].text, /No tienes permiso/);
    assert.equal(calls.length, callCount);
    assert.ok(audit.some((event) => event.event === "server.diagnostic.denied" && event.targetId === serverId && event.actorId === reader.id));
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});
