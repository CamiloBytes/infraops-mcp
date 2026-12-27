import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";

Object.assign(process.env, {
  NODE_ENV: "test",
  PUBLIC_URL: "http://localhost:5173",
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
  OPERATION_TIMEOUT_MS: "40",
});

const { InfrastructureService } = await import("../dist/services/infrastructure-service.js");
const { encryptSecret } = await import("../dist/crypto.js");

test("motor de operaciones: aplica timeout duro, revierte y registra fallo", async () => {
  const requester = { id: randomUUID(), email: "req@test.local", displayName: "Solicitante", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
  const approver = { id: randomUUID(), email: "app@test.local", displayName: "Aprobador", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
  const server = {
    id: randomUUID(),
    name: "Windows Timeout",
    host: "windows.timeout.test",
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
  const operations = new Map();
  const audits = [];
  const repository = {
    async getServer(id) { return id === server.id ? { ...server } : null; },
    async createOperation(input) {
      const id = randomUUID();
      const operation = {
        id,
        operationId: input.operationId,
        serverId: input.serverId,
        serverName: server.name,
        paramsJson: JSON.stringify(input.params),
        planJson: JSON.stringify(input.plan),
        requestedBy: input.requestedBy.id,
        requestedByName: input.requestedBy.displayName,
        approvedBy: null,
        status: "pending",
        createdAt: new Date().toISOString(),
        finishedAt: null,
        result: null,
        justification: input.justification ?? null,
        ticket: input.ticket ?? null,
      };
      operations.set(id, operation);
      return structuredClone(operation);
    },
    async getOperation(id) { const op = operations.get(id); return op ? structuredClone(op) : null; },
    async decideOperation(id, actor, decision) {
      const op = operations.get(id);
      if (!op || op.status !== "pending") return null;
      op.status = decision;
      op.approvedBy = actor.id;
      return structuredClone(op);
    },
    async finishOperation(id, status, result) {
      const op = operations.get(id);
      if (!op || op.status !== "approved") return;
      op.status = status;
      op.result = result;
      op.finishedAt = new Date().toISOString();
    },
    async addAudit(actorId, eventType, targetType, targetId, details) {
      audits.push({ actorId, eventType, targetType, targetId, details });
    },
  };
  const calls = [];
  const connector = {
    async getWindowsServiceState(_server, _credentials, serviceName) {
      calls.push(["state", serviceName]);
      return { serviceName, status: "running", startMode: "automatic" };
    },
    async setWindowsServiceState(_server, _credentials, serviceName, action) {
      calls.push(["set", serviceName, action]);
      if (action === "restart") await new Promise((resolve) => setTimeout(resolve, 200));
      return { serviceName, status: "running", startMode: "automatic" };
    },
  };
  const service = new InfrastructureService(repository, { winrm: connector, ssh: connector });
  const pending = await service.requestOperation(requester, {
    operationId: "windows.service.control",
    serverId: server.id,
    params: { serviceName: "Spooler", action: "restart" },
    justification: "Reinicio controlado de prueba para mantenimiento",
    ticket: "INC-3001",
  });
  assert.equal(pending.status, "pending");
  const result = await service.approveOperation(approver, pending.id);
  assert.equal(result.status, "failed");
  const payload = JSON.parse(result.result);
  assert.equal(payload.rollback, "succeeded");
  assert.equal(payload.error, "No se pudo completar la operación");
  assert.ok(calls.some((call) => call[0] === "set" && call[2] === "restart"));
  assert.ok(calls.some((call) => call[0] === "set" && call[2] === "start"));
  assert.ok(audits.some((event) => event.eventType === "operation.failed"));
});
