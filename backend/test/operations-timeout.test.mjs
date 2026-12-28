import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";
import { attachOperationQueueStorage } from "./helpers/operation-queue-storage.mjs";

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
        attempts: 0,
        maxAttempts: 1,
        requiredApprovals: input.requiredApprovals ?? 1,
        approvalCount: 0,
        approverIds: [],
        availableAt: new Date().toISOString(),
        lastError: null,
        lockedAt: null,
        workerId: null,
        breakGlass: input.breakGlass === true,
      };
      operations.set(id, operation);
      return structuredClone(operation);
    },
    async getOperation(id) { const op = operations.get(id); return op ? structuredClone(op) : null; },
    async listOperations() { return [...operations.values()].map((operation) => structuredClone(operation)); },
    async listOperationWindows() { return []; },
    async decideOperation(id, actor, decision, options = {}) {
      const op = operations.get(id);
      if (!op || op.status !== "pending") return null;
      op.approvedBy = actor.id;
      if (decision === "rejected") {
        op.status = "rejected";
        op.finishedAt = new Date().toISOString();
        op.result = "Rechazada";
      } else {
        op.status = "queued";
        op.attempts = 0;
        op.maxAttempts = options.maxAttempts ?? 1;
        op.availableAt = new Date().toISOString();
        op.lastError = null;
        op.lockedAt = null;
        op.workerId = null;
      }
      return structuredClone(op);
    },
    async addAudit(actorId, eventType, targetType, targetId, details) {
      audits.push({ actorId, eventType, targetType, targetId, details });
    },
  };
  attachOperationQueueStorage(repository, operations);
  const calls = [];
  const connector = {
    capabilities: ["windows.service"],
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
  const approved = await service.approveOperation(approver, pending.id);
  assert.equal(approved.status, "queued");
  assert.equal(await service.processNextQueuedOperation("test-worker"), true);
  const result = await service.getOperation(approver, pending.id);
  assert.equal(result.status, "failed");
  const payload = JSON.parse(result.result);
  assert.equal(payload.rollback, "succeeded");
  assert.equal(payload.error, "No se pudo completar la operación");
  assert.equal(payload.auditRef, `operation:${pending.id}`);
  assert.match(payload.errorDetail, /Tiempo de ejecución de la operación agotado/);
  assert.ok(calls.some((call) => call[0] === "set" && call[2] === "restart"));
  assert.ok(calls.some((call) => call[0] === "set" && call[2] === "start"));
  assert.ok(audits.some((event) => event.eventType === "operation.failed"));
});
