import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";

Object.assign(process.env, {
  NODE_ENV: "test",
  PUBLIC_URL: "http://localhost:5173",
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
});

const { InfrastructureService } = await import("../dist/services/infrastructure-service.js");
const { OperationWorker } = await import("../dist/operations/worker.js");
const { encryptSecret } = await import("../dist/crypto.js");

function createHarness({ delayMs = 0 } = {}) {
  const requester = { id: randomUUID(), email: "req@queue.test", displayName: "Solicitante", role: "operator", provider: "local", allowedServerIds: null, permissionOverrides: {} };
  const approver = { id: randomUUID(), email: "app@queue.test", displayName: "Aprobador", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
  const server = {
    id: randomUUID(),
    name: "Windows Queue",
    host: "windows.queue.test",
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
  let failGetServerOnce = false;
  const repository = {
    async getServer(id) {
      if (failGetServerOnce) {
        failGetServerOnce = false;
        throw new Error("fallo simulado de base de datos");
      }
      return id === server.id ? { ...server } : null;
    },
    async createOperation(input) {
      const now = new Date().toISOString();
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
        createdAt: now,
        finishedAt: null,
        result: null,
        justification: input.justification ?? null,
        ticket: input.ticket ?? null,
        attempts: 0,
        maxAttempts: 1,
        availableAt: now,
        lastError: null,
        lockedAt: null,
        workerId: null,
        breakGlass: input.breakGlass === true,
      };
      operations.set(id, operation);
      return structuredClone(operation);
    },
    async getOperation(id) {
      const operation = operations.get(id);
      return operation ? structuredClone(operation) : null;
    },
    async listOperationWindows() { return []; },
    async decideOperation(id, actor, decision, options = {}) {
      const operation = operations.get(id);
      if (!operation || operation.status !== "pending" || operation.requestedBy === actor.id) return null;
      operation.approvedBy = actor.id;
      if (decision === "rejected") {
        operation.status = "rejected";
        operation.finishedAt = new Date().toISOString();
        operation.result = "Rechazada";
      } else {
        operation.status = "queued";
        operation.attempts = 0;
        operation.maxAttempts = options.maxAttempts ?? 1;
        operation.availableAt = new Date().toISOString();
        operation.lastError = null;
        operation.lockedAt = null;
        operation.workerId = null;
      }
      return structuredClone(operation);
    },
    async claimOperation(workerId, now) {
      const candidates = [...operations.values()]
        .filter((operation) => operation.status === "queued" && new Date(operation.availableAt).getTime() <= now.getTime())
        .sort((left, right) => new Date(left.availableAt).getTime() - new Date(right.availableAt).getTime() || new Date(left.createdAt).getTime() - new Date(right.createdAt).getTime());
      for (const operation of candidates) {
        if ([...operations.values()].some((item) => item.status === "running" && item.serverId === operation.serverId)) continue;
        operation.status = "running";
        operation.workerId = workerId;
        operation.lockedAt = now.toISOString();
        operation.attempts += 1;
        operation.lastError = null;
        return structuredClone(operation);
      }
      return null;
    },
    async recoverStaleOperations(now, cutoff) {
      const recovered = [];
      for (const operation of operations.values()) {
        if (operation.status !== "running" || new Date(operation.lockedAt).getTime() >= cutoff.getTime()) continue;
        if (operation.attempts >= operation.maxAttempts) {
          operation.status = "failed";
          operation.finishedAt = now.toISOString();
          operation.lockedAt = null;
          operation.lastError = "Ejecución interrumpida; reintentos agotados";
          operation.result = JSON.stringify({ operationId: operation.operationId, error: "Ejecución interrumpida antes de confirmar", attempts: operation.attempts });
        } else {
          operation.status = "queued";
          operation.availableAt = now.toISOString();
          operation.lockedAt = null;
          operation.workerId = null;
          operation.lastError = "Ejecución interrumpida; se reintentará";
        }
        recovered.push(structuredClone(operation));
      }
      return recovered;
    },
    async requeueOperation(id, workerId, availableAt, error) {
      const operation = operations.get(id);
      if (!operation || operation.status !== "running" || operation.workerId !== workerId) return false;
      operation.status = "queued";
      operation.availableAt = availableAt.toISOString();
      operation.lockedAt = null;
      operation.workerId = null;
      operation.lastError = error;
      return true;
    },
    async finishOperation(id, workerId, status, result, lastError) {
      const operation = operations.get(id);
      if (!operation || operation.status !== "running" || operation.workerId !== workerId) return false;
      operation.status = status;
      operation.result = result;
      operation.finishedAt = new Date().toISOString();
      operation.lockedAt = null;
      if (lastError !== undefined) operation.lastError = lastError;
      return true;
    },
    async addAudit(actorId, eventType, targetType, targetId, details) {
      audits.push({ actorId, eventType, targetType, targetId, details });
    },
  };
  const calls = [];
  let startMode = "automatic";
  let active = 0;
  let maxActive = 0;
  const connector = {
    async getWindowsServiceState(_server, _credentials, serviceName) {
      return { serviceName, status: "running", startMode };
    },
    async setWindowsServiceStartupType(_server, _credentials, serviceName, startupType) {
      active += 1;
      maxActive = Math.max(maxActive, active);
      calls.push({ serviceName, startupType });
      try {
        if (delayMs > 0) await new Promise((resolve) => setTimeout(resolve, delayMs));
        startMode = startupType;
        return { serviceName, status: "running", startMode };
      } finally {
        active -= 1;
      }
    },
  };
  const service = new InfrastructureService(repository, { winrm: connector, ssh: connector });
  return {
    requester, approver, server, operations, audits, calls, repository, service, connector,
    maxActive: () => maxActive,
    failNextGetServer() { failGetServerOnce = true; },
    async queueOperation(startupType) {
      const pending = await service.requestOperation(requester, {
        operationId: "windows.service.set_start_mode",
        serverId: server.id,
        params: { serviceName: "Spooler", startupType },
        justification: "Cambio de modo de inicio para mantenimiento",
        ticket: "INC-QUEUE",
      });
      return service.approveOperation(approver, pending.id);
    },
  };
}

test("cola persistente: serializa operaciones por servidor y respeta el orden FIFO", async () => {
  const harness = createHarness({ delayMs: 25 });
  const first = await harness.queueOperation("manual");
  const second = await harness.queueOperation("disabled");
  assert.equal(first.status, "queued");
  assert.equal(second.status, "queued");

  const processing = harness.service.processNextQueuedOperation("worker-1", new Date());
  await new Promise((resolve) => setTimeout(resolve, 5));
  assert.equal(await harness.service.processNextQueuedOperation("worker-2", new Date()), false);
  assert.equal(await processing, true);
  assert.equal(harness.maxActive(), 1);
  assert.equal((await harness.repository.getOperation(first.id)).status, "succeeded");
  assert.equal((await harness.repository.getOperation(second.id)).status, "queued");
  assert.deepEqual(harness.calls.map((call) => call.startupType), ["manual"]);

  assert.equal(await harness.service.processNextQueuedOperation("worker-2", new Date()), true);
  assert.equal((await harness.repository.getOperation(second.id)).status, "succeeded");
  assert.deepEqual(harness.calls.map((call) => call.startupType), ["manual", "disabled"]);
});

test("cola persistente: recupera leases vencidos y reintenta hasta agotar maxAttempts", async () => {
  const recoveredHarness = createHarness();
  const retryable = await recoveredHarness.queueOperation("manual");
  const stored = recoveredHarness.operations.get(retryable.id);
  stored.status = "running";
  stored.attempts = 1;
  stored.maxAttempts = 2;
  stored.workerId = "worker-caido";
  stored.lockedAt = new Date(Date.now() - 600_000).toISOString();
  assert.equal(await recoveredHarness.service.processNextQueuedOperation("worker-recovery", new Date()), true);
  const recovered = await recoveredHarness.repository.getOperation(retryable.id);
  assert.equal(recovered.status, "succeeded");
  assert.equal(recovered.attempts, 2);
  assert.ok(recoveredHarness.audits.some((event) => event.eventType === "operation.retry.scheduled" && event.details.reason === "lease_expired"));
  assert.ok(recoveredHarness.audits.some((event) => event.eventType === "operation.succeeded"));

  const exhaustedHarness = createHarness();
  const exhausted = await exhaustedHarness.queueOperation("disabled");
  const storedExhausted = exhaustedHarness.operations.get(exhausted.id);
  storedExhausted.status = "running";
  storedExhausted.attempts = 2;
  storedExhausted.maxAttempts = 2;
  storedExhausted.workerId = "worker-caido";
  storedExhausted.lockedAt = new Date(Date.now() - 600_000).toISOString();
  assert.equal(await exhaustedHarness.service.processNextQueuedOperation("worker-recovery", new Date()), false);
  const failed = await exhaustedHarness.repository.getOperation(exhausted.id);
  assert.equal(failed.status, "failed");
  assert.ok(exhaustedHarness.audits.some((event) => event.eventType === "operation.failed" && event.details.reason === "lease_expired"));
});

test("cola persistente: un error inesperado del worker se reprograma con backoff", async () => {
  const harness = createHarness();
  const queued = await harness.queueOperation("manual");
  harness.failNextGetServer();
  const now = new Date();
  assert.equal(await harness.service.processNextQueuedOperation("worker-error", now), true);
  const requeued = await harness.repository.getOperation(queued.id);
  assert.equal(requeued.status, "queued");
  assert.equal(requeued.attempts, 1);
  assert.ok(new Date(requeued.availableAt).getTime() > now.getTime());
  assert.ok(harness.audits.some((event) => event.eventType === "operation.retry.scheduled" && event.details.reason === "worker_error"));

  const later = new Date(now.getTime() + 6_000);
  assert.equal(await harness.service.processNextQueuedOperation("worker-error", later), true);
  const succeeded = await harness.repository.getOperation(queued.id);
  assert.equal(succeeded.status, "succeeded");
  assert.equal(succeeded.attempts, 2);
});

test("OperationWorker: arranca con concurrencia y se detiene limpiamente", async () => {
  const seen = [];
  const processor = {
    async processNextQueuedOperation(workerId) {
      seen.push(workerId);
      await new Promise((resolve) => setTimeout(resolve, 5));
      return false;
    },
  };
  const worker = new OperationWorker(processor, { workerId: "test-worker", concurrency: 2, pollIntervalMs: 10 });
  worker.start();
  await new Promise((resolve) => setTimeout(resolve, 35));
  await worker.stop(1_000);
  assert.ok(seen.includes("test-worker:0"));
  assert.ok(seen.includes("test-worker:1"));
  const callsAfterStop = seen.length;
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(seen.length, callsAfterStop);
});
