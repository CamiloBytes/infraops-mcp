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
const { encryptSecret } = await import("../dist/crypto.js");
const { WinRmConnector } = await import("../dist/connectors/winrm-connector.js");

const password = "password123";
const passwordHash = await bcrypt.hash(password, 4);
const admin1 = { id: randomUUID(), email: "admin1@test.local", displayName: "Admin Uno", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const admin2 = { id: randomUUID(), email: "admin2@test.local", displayName: "Admin Dos", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const reader = { id: randomUUID(), email: "reader@test.local", displayName: "Lector", role: "reader", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const scopedAdmin = { id: randomUUID(), email: "scoped@test.local", displayName: "Admin Acotado", role: "admin", provider: "local", allowedServerIds: [], permissionOverrides: {} };
const users = [admin1, admin2, reader, scopedAdmin];

const windowsServer = {
  id: randomUUID(),
  name: "Windows Demo",
  host: "windows.example.test",
  os: "windows",
  connector: "winrm",
  port: 5986,
  location: "on_premise",
  tags: [],
  fileRoots: [],
  credentialConfigured: true,
  credentialCiphertext: encryptSecret(JSON.stringify({ username: "fixture", password: "fixture-secret" })),
  createdAt: "2026-12-27T00:00:00.000Z",
};
const linuxServer = {
  ...windowsServer,
  id: randomUUID(),
  name: "Linux Demo",
  host: "linux.example.test",
  os: "linux",
  connector: "ssh",
  port: 22,
};
const servers = [windowsServer, linuxServer];
const audits = [];
const operations = new Map();

function publicServer(server) {
  const { credentialCiphertext: _ciphertext, ...record } = server;
  return record;
}

function applyOperationFilter(operation, filter) {
  if (filter.requestedBy && operation.requestedBy !== filter.requestedBy) return false;
  if (filter.allowedServerIds !== null && filter.allowedServerIds !== undefined && !filter.allowedServerIds.includes(operation.serverId)) return false;
  return true;
}

const repository = {
  async getLocalUserCredentials(email) {
    const user = users.find((item) => item.email === email);
    return user ? { user, passwordHash } : null;
  },
  async getUserById(id) { return users.find((item) => item.id === id) ?? null; },
  async getServer(id) {
    const server = servers.find((item) => item.id === id);
    return server ? { ...server } : null;
  },
  async listServers(scope) {
    return servers.filter((server) => scope.allowedServerIds === null || scope.allowedServerIds.includes(server.id)).map(publicServer);
  },
  async addAudit(actorId, eventType, targetType, targetId, details) {
    audits.push({ actorId, eventType, targetType, targetId, details });
  },
  async createOperation(input) {
    const id = randomUUID();
    const operation = {
      id,
      operationId: input.operationId,
      serverId: input.serverId,
      serverName: servers.find((server) => server.id === input.serverId)?.name ?? "",
      paramsJson: JSON.stringify(input.params),
      planJson: JSON.stringify(input.plan),
      requestedBy: input.requestedBy.id,
      requestedByName: input.requestedBy.displayName,
      approvedBy: null,
      status: "pending",
      createdAt: new Date().toISOString(),
      finishedAt: null,
      result: null,
    };
    operations.set(id, operation);
    return structuredClone(operation);
  },
  async listOperations(filter) {
    return [...operations.values()].filter((operation) => applyOperationFilter(operation, filter)).map(structuredClone);
  },
  async getOperation(id, filter) {
    const operation = operations.get(id);
    return operation && applyOperationFilter(operation, filter) ? structuredClone(operation) : null;
  },
  async decideOperation(id, actor, decision) {
    const operation = operations.get(id);
    if (!operation || operation.status !== "pending" || operation.requestedBy === actor.id) return null;
    if (actor.allowedServerIds !== null && !actor.allowedServerIds.includes(operation.serverId)) return null;
    operation.status = decision;
    operation.approvedBy = actor.id;
    if (decision === "rejected") {
      operation.finishedAt = new Date().toISOString();
      operation.result = "Rechazada";
    }
    return structuredClone(operation);
  },
  async finishOperation(id, status, result) {
    const operation = operations.get(id);
    if (!operation || operation.status !== "approved") return;
    operation.status = status;
    operation.result = result;
    operation.finishedAt = new Date().toISOString();
  },
};

function makeConnector() {
  const calls = [];
  let failNextFirewallSet = false;
  let firewallEnabled = true;
  return {
    calls,
    failNextFirewallSet(value) { failNextFirewallSet = value; },
    async checkConnection() {},
    async health() { return {}; },
    async listServices() { return []; },
    async changeService() { return "ok"; },
    async getFirewallRuleState(_server, _credentials, ruleName) {
      calls.push(["getFirewallRuleState", ruleName]);
      return { name: ruleName, enabled: firewallEnabled, profile: "Any", direction: "Inbound", action: "Allow" };
    },
    async setFirewallRuleEnabled(_server, _credentials, ruleName, enabled) {
      calls.push(["setFirewallRuleEnabled", ruleName, enabled]);
      if (failNextFirewallSet) {
        failNextFirewallSet = false;
        throw new Error("fallo remoto de prueba");
      }
      firewallEnabled = enabled;
      return { name: ruleName, enabled, profile: null, direction: null, action: null };
    },
    async getScheduledTaskState(_server, _credentials, taskName, taskPath) {
      calls.push(["getScheduledTaskState", taskName, taskPath]);
      return { taskName, taskPath, state: "Ready", enabled: true };
    },
    async setScheduledTaskEnabled(_server, _credentials, taskName, taskPath, enabled) {
      calls.push(["setScheduledTaskEnabled", taskName, taskPath, enabled]);
      return { taskName, taskPath, state: enabled ? "Ready" : "Disabled", enabled };
    },
  };
}

test("motor de operaciones: catálogo, solicitud, aprobación, ejecución y rollback", async () => {
  const connector = makeConnector();
  const app = createApp({ repository, registry: { winrm: connector, ssh: connector }, sessionStore: new session.MemoryStore() });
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
    return { status: response.status, json: text ? JSON.parse(text) : null };
  }
  async function login(email) {
    const result = await request("/api/auth/local", { method: "POST", body: { email, password } });
    assert.equal(result.status, 200);
    const setCookie = (await fetch(base + "/api/auth/local", {
      method: "POST", headers: { "content-type": "application/json", origin: "http://localhost:5173" }, body: JSON.stringify({ email, password }),
    })).headers.get("set-cookie");
    assert.ok(setCookie);
    return setCookie.split(";")[0];
  }
  try {
    const admin1Cookie = await login(admin1.email);
    const admin2Cookie = await login(admin2.email);
    const readerCookie = await login(reader.email);
    const scopedCookie = await login(scopedAdmin.email);

    const catalog = await request("/api/operations/catalog", { cookie: admin1Cookie });
    assert.equal(catalog.status, 200);
    assert.equal(catalog.json.operations.length, 2);
    assert.ok(catalog.json.operations.every((entry) => entry.requiresApproval && entry.supportsDryRun && entry.allowed === true));

    const invalid = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Regla*" , enabled: false } },
    });
    assert.equal(invalid.status, 400);
    const wrongOs = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: linuxServer.id, params: { ruleName: "Regla", enabled: false } },
    });
    assert.equal(wrongOs.status, 400);
    const readerRequest = await request("/api/operations", {
      method: "POST", cookie: readerCookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Regla", enabled: false } },
    });
    assert.equal(readerRequest.status, 403);

    const created = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Mi Regla", enabled: false } },
    });
    assert.equal(created.status, 201);
    const operation = created.json.operation;
    assert.equal(operation.status, "pending");
    const plan = JSON.parse(operation.planJson);
    assert.equal(plan.before, true);
    assert.equal(plan.requested, false);
    assert.ok(audits.some((event) => event.eventType === "operation.requested" && event.targetId === operation.id));
    assert.ok(connector.calls.some((call) => call[0] === "getFirewallRuleState"));

    const ownApproval = await request(`/api/operations/${operation.id}/approve`, { method: "POST", cookie: admin1Cookie });
    assert.equal(ownApproval.status, 403);
    const scopedApproval = await request(`/api/operations/${operation.id}/approve`, { method: "POST", cookie: scopedCookie });
    assert.equal(scopedApproval.status, 404);

    const approved = await request(`/api/operations/${operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(approved.status, 200);
    assert.equal(approved.json.operation.status, "succeeded");
    assert.deepEqual(JSON.parse(approved.json.operation.result), {
      operationId: "windows.firewall.rule.set_enabled",
      target: "firewall:Mi Regla",
      before: true,
      requested: false,
      enabled: false,
      verified: true,
    });
    assert.ok(connector.calls.some((call) => call[0] === "setFirewallRuleEnabled" && call[2] === false));
    assert.ok(audits.some((event) => event.eventType === "operation.approved"));
    assert.ok(audits.some((event) => event.eventType === "operation.succeeded"));

    const scheduled = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.scheduled_task.set_enabled", serverId: windowsServer.id, params: { taskName: "Tarea", taskPath: "\\", enabled: false } },
    });
    assert.equal(scheduled.status, 201);
    const rejected = await request(`/api/operations/${scheduled.json.operation.id}/reject`, { method: "POST", cookie: admin2Cookie });
    assert.equal(rejected.status, 200);
    assert.equal(rejected.json.operation.status, "rejected");
    assert.ok(!connector.calls.some((call) => call[0] === "setScheduledTaskEnabled"));

    connector.failNextFirewallSet(true);
    const failing = await request("/api/operations", {
      method: "POST", cookie: admin1Cookie,
      body: { operationId: "windows.firewall.rule.set_enabled", serverId: windowsServer.id, params: { ruleName: "Mi Regla", enabled: true } },
    });
    const failed = await request(`/api/operations/${failing.json.operation.id}/approve`, { method: "POST", cookie: admin2Cookie });
    assert.equal(failed.status, 200);
    assert.equal(failed.json.operation.status, "failed");
    const failedPayload = JSON.parse(failed.json.operation.result);
    assert.equal(failedPayload.rollback, "succeeded");
    assert.equal(failedPayload.before, false);
    assert.equal(failedPayload.requested, true);
    assert.equal(connector.calls.filter((call) => call[0] === "setFirewallRuleEnabled" && call[2] === false).length, 2);
    assert.ok(audits.some((event) => event.eventType === "operation.failed"));
  } finally {
    server.close();
    await once(server, "close");
  }
});

test("WinRM: operaciones de firewall y tarea programada normalizan respuestas y validan nombres", async () => {
  const modes = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode === "firewallRuleState") return { name: "Regla", enabled: "True", profile: "Any", direction: "Inbound", action: "Allow" };
    if (mode === "setFirewallRule") return { name: "Regla", enabled: "False" };
    if (mode === "scheduledTaskState") return { taskName: "Tarea", taskPath: "\\", state: "Disabled", enabled: false };
    if (mode === "setScheduledTask") return { taskName: "Tarea", taskPath: "\\", state: "Ready", enabled: true };
    return null;
  });
  const serverRecord = { ...windowsServer, credentialCiphertext: undefined };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const firewall = await connector.getFirewallRuleState(serverRecord, credentials, "Regla");
  assert.equal(firewall.enabled, true);
  assert.equal(firewall.action, "Allow");
  const changed = await connector.setFirewallRuleEnabled(serverRecord, credentials, "Regla", false);
  assert.equal(changed.enabled, false);
  const task = await connector.getScheduledTaskState(serverRecord, credentials, "Tarea", "\\");
  assert.equal(task.enabled, false);
  const enabledTask = await connector.setScheduledTaskEnabled(serverRecord, credentials, "Tarea", "\\", true);
  assert.equal(enabledTask.enabled, true);
  assert.deepEqual(modes.map((entry) => entry.mode), ["firewallRuleState", "setFirewallRule", "scheduledTaskState", "setScheduledTask"]);
  await assert.rejects(() => connector.getFirewallRuleState(serverRecord, credentials, "Regla*"), /no es válido/);
  await assert.rejects(() => connector.getScheduledTaskState(serverRecord, credentials, "Tarea", "no-absoluta"), /no es válida/);
});
