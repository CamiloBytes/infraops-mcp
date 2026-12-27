import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { createOperationQueueStorage } from "./helpers/operation-queue-storage.mjs";

const {
  OperationQueue,
  STALE_EXHAUSTED_ERROR,
  STALE_EXHAUSTED_RESULT_ERROR,
  STALE_RETRY_ERROR,
  WORKER_UNEXPECTED_ERROR,
} = await import("../dist/operations/queue.js");

function makeOperation(overrides = {}) {
  const now = new Date("2026-12-27T00:00:00.000Z").toISOString();
  return {
    id: randomUUID(),
    operationId: "windows.service.control",
    serverId: randomUUID(),
    serverName: "Server",
    paramsJson: "{}",
    planJson: "{}",
    requestedBy: "requester-id",
    requestedByName: "Requester",
    approvedBy: "approver-id",
    status: "queued",
    createdAt: now,
    finishedAt: null,
    result: null,
    justification: "Motivo documentado",
    ticket: "INC-1",
    attempts: 0,
    maxAttempts: 2,
    availableAt: now,
    lastError: null,
    breakGlass: false,
    workerId: null,
    lockedAt: null,
    ...overrides,
  };
}

function createQueue(operations, options = {}) {
  const audits = [];
  const storage = createOperationQueueStorage(operations, options.storage);
  const queue = new OperationQueue(storage, async (actorId, eventType, operationId, details) => {
    audits.push({ actorId, eventType, operationId, details });
  }, {
    leaseTimeoutMs: 1_000,
    retryBackoffMs: 100,
    maxRetryBackoffMs: 1_000,
    recoveryIntervalMs: 60_000,
    ...options.queue,
  });
  return { queue, audits, storage };
}

test("queue module: claim FIFO, bloqueo por servidor y ownership del lease", async () => {
  const server = randomUUID();
  const otherServer = randomUUID();
  const now = new Date("2026-12-27T00:00:10.000Z");
  const first = makeOperation({ serverId: server, availableAt: "2026-12-27T00:00:00.000Z", createdAt: "2026-12-27T00:00:00.000Z" });
  const second = makeOperation({ serverId: server, availableAt: "2026-12-27T00:00:01.000Z", createdAt: "2026-12-27T00:00:01.000Z" });
  const other = makeOperation({ serverId: otherServer, availableAt: "2026-12-27T00:00:02.000Z", createdAt: "2026-12-27T00:00:02.000Z" });
  const operations = new Map([first, second, other].map((operation) => [operation.id, structuredClone(operation)]));
  const { queue } = createQueue(operations);

  const claimedFirst = await queue.claimNext("worker-1", now);
  assert.equal(claimedFirst.id, first.id);
  assert.equal(claimedFirst.status, "running");
  assert.equal(claimedFirst.attempts, 1);
  assert.equal(claimedFirst.workerId, "worker-1");
  assert.equal(claimedFirst.lockedAt, now.toISOString());

  const claimedOther = await queue.claimNext("worker-2", now);
  assert.equal(claimedOther.id, other.id);

  assert.equal(await queue.claimNext("worker-2", now), null);
  assert.equal(operations.get(second.id).status, "queued");

  assert.equal(await queue.extendLease(first.id, "worker-2", new Date(now.getTime() + 100)), false);
  const leaseNow = new Date(now.getTime() + 200);
  assert.equal(await queue.extendLease(first.id, "worker-1", leaseNow), true);
  assert.equal(operations.get(first.id).lockedAt, leaseNow.toISOString());
  assert.equal(await queue.extendLease(other.id, "worker-1"), false);
});

test("queue module: processNext reintenta con backoff exponencial y falla al agotar intentos", async () => {
  const now = new Date("2026-12-27T00:00:00.000Z");
  const retry = makeOperation({ maxAttempts: 2 });
  const operations = new Map([[retry.id, structuredClone(retry)]]);
  const { queue, audits } = createQueue(operations);

  assert.equal(await queue.processNext("worker-1", async (operation) => {
    assert.equal(operation.id, retry.id);
    return {
      status: "failed",
      result: JSON.stringify({ error: "fallo temporal" }),
      audit: { operationId: operation.operationId, serverId: operation.serverId, rollback: "not_attempted" },
      retryable: true,
      errorSummary: "fallo temporal",
    };
  }, now), true);
  const requeued = operations.get(retry.id);
  assert.equal(requeued.status, "queued");
  assert.equal(requeued.attempts, 1);
  assert.equal(requeued.workerId, null);
  assert.equal(requeued.lockedAt, null);
  assert.equal(requeued.availableAt, new Date(now.getTime() + 100).toISOString());
  assert.equal(requeued.lastError, "fallo temporal");
  assert.ok(audits.some((event) => event.eventType === "operation.retry.scheduled"
    && event.operationId === retry.id
    && event.details.nextAttemptAt === new Date(now.getTime() + 100).toISOString()));

  let executedBeforeAvailable = false;
  assert.equal(await queue.processNext("worker-1", async () => {
    executedBeforeAvailable = true;
    throw new Error("no debe ejecutarse antes de availableAt");
  }, new Date(now.getTime() + 50)), false);
  assert.equal(executedBeforeAvailable, false);

  assert.equal(await queue.processNext("worker-1", async (operation) => {
    assert.equal(operation.id, retry.id);
    return {
      status: "failed",
      result: JSON.stringify({ error: "fallo definitivo" }),
      audit: { operationId: operation.operationId, serverId: operation.serverId, rollback: "not_attempted" },
      retryable: true,
      errorSummary: "fallo definitivo",
    };
  }, new Date(now.getTime() + 100)), true);
  const failed = operations.get(retry.id);
  assert.equal(failed.status, "failed");
  assert.equal(failed.attempts, 2);
  assert.equal(failed.workerId, "worker-1");
  assert.equal(failed.lockedAt, null);
  assert.equal(failed.finishedAt, new Date(now.getTime() + 100).toISOString());
  assert.equal(failed.lastError, "fallo definitivo");
  assert.ok(audits.some((event) => event.eventType === "operation.failed" && event.operationId === retry.id));
});

test("queue module: éxito limpia lastError y un error inesperado se reprograma o falla al agotar intentos", async () => {
  const now = new Date("2026-12-27T00:00:00.000Z");
  const success = makeOperation({ serverId: randomUUID(), lastError: "anterior" });
  const unexpected = makeOperation({ serverId: randomUUID(), maxAttempts: 2 });
  const operations = new Map([success, unexpected].map((operation) => [operation.id, structuredClone(operation)]));
  const { queue, audits } = createQueue(operations);

  assert.equal(await queue.processNext("worker-ok", async (operation) => ({
    status: "succeeded",
    result: JSON.stringify({ observed: "ok" }),
    audit: { operationId: operation.operationId, serverId: operation.serverId, verified: true },
  }), now), true);
  const succeeded = operations.get(success.id);
  assert.equal(succeeded.status, "succeeded");
  assert.equal(succeeded.lastError, null);
  assert.equal(succeeded.result, JSON.stringify({ observed: "ok" }));
  assert.ok(audits.some((event) => event.eventType === "operation.succeeded" && event.operationId === success.id));

  assert.equal(await queue.processNext("worker-error", async () => {
    throw new Error("error inesperado de prueba");
  }, now), true);
  const requeued = operations.get(unexpected.id);
  assert.equal(requeued.status, "queued");
  assert.equal(requeued.attempts, 1);
  assert.equal(requeued.lastError, WORKER_UNEXPECTED_ERROR);
  assert.ok(audits.some((event) => event.eventType === "operation.retry.scheduled"
    && event.operationId === unexpected.id
    && event.details.reason === "worker_error"));

  assert.equal(await queue.processNext("worker-error", async () => {
    throw new Error("segundo error inesperado");
  }, new Date(now.getTime() + 100)), true);
  const failed = operations.get(unexpected.id);
  assert.equal(failed.status, "failed");
  assert.equal(failed.attempts, 2);
  assert.equal(failed.lastError, WORKER_UNEXPECTED_ERROR);
  assert.deepEqual(JSON.parse(failed.result), { operationId: unexpected.operationId, error: WORKER_UNEXPECTED_ERROR });
  assert.ok(audits.some((event) => event.eventType === "operation.failed"
    && event.operationId === unexpected.id
    && event.details.rollback === "not_attempted"));
});

test("queue module: recupera leases vencidos, agota intentos, audita y respeta la cadencia", async () => {
  const now = new Date("2026-12-27T01:00:00.000Z");
  const staleTime = new Date(now.getTime() - 60_000).toISOString();
  const retry = makeOperation({
    serverId: randomUUID(), status: "running", attempts: 1, maxAttempts: 2,
    workerId: "dead-worker", lockedAt: staleTime, availableAt: staleTime,
  });
  const exhausted = makeOperation({
    serverId: randomUUID(), status: "running", attempts: 2, maxAttempts: 2,
    workerId: "dead-worker", lockedAt: staleTime, availableAt: staleTime, approvedBy: null,
  });
  const fresh = makeOperation({
    serverId: randomUUID(), status: "running", attempts: 1, maxAttempts: 2,
    workerId: "live-worker", lockedAt: new Date(now.getTime() - 100).toISOString(),
  });
  const operations = new Map([retry, exhausted, fresh].map((operation) => [operation.id, structuredClone(operation)]));
  const { queue, audits } = createQueue(operations);

  const recovered = await queue.recoverIfDue(now);
  assert.equal(recovered.length, 2);
  const requeued = operations.get(retry.id);
  assert.equal(requeued.status, "queued");
  assert.equal(requeued.workerId, null);
  assert.equal(requeued.lockedAt, null);
  assert.equal(requeued.availableAt, now.toISOString());
  assert.equal(requeued.lastError, STALE_RETRY_ERROR);
  assert.ok(audits.some((event) => event.eventType === "operation.retry.scheduled"
    && event.operationId === retry.id
    && event.details.reason === "lease_expired"
    && event.details.attempts === 1));
  const failed = operations.get(exhausted.id);
  assert.equal(failed.status, "failed");
  assert.equal(failed.lockedAt, null);
  assert.equal(failed.finishedAt, now.toISOString());
  assert.equal(failed.lastError, STALE_EXHAUSTED_ERROR);
  assert.deepEqual(JSON.parse(failed.result), {
    operationId: exhausted.operationId,
    error: STALE_EXHAUSTED_RESULT_ERROR,
    attempts: 2,
  });
  assert.ok(audits.some((event) => event.eventType === "operation.failed"
    && event.operationId === exhausted.id
    && event.details.reason === "lease_expired"
    && event.details.rollback === "unknown"));
  assert.equal(operations.get(fresh.id).status, "running");

  const anotherStale = makeOperation({
    serverId: randomUUID(), status: "running", attempts: 1, maxAttempts: 2,
    workerId: "dead-worker", lockedAt: staleTime,
  });
  operations.set(anotherStale.id, structuredClone(anotherStale));
  assert.deepEqual(await queue.recoverIfDue(new Date(now.getTime() + 1_000)), []);
  assert.equal(operations.get(anotherStale.id).status, "running");
  const later = new Date(now.getTime() + 60_000);
  const laterRecovered = await queue.recoverIfDue(later);
  assert.equal(laterRecovered.length, 2);
  assert.ok(laterRecovered.some((operation) => operation.id === anotherStale.id));
  assert.equal(operations.get(anotherStale.id).status, "queued");
});

test("queue module: heartbeat renueva el lease durante una ejecución larga", async () => {
  const now = new Date(Date.now() - 60_000);
  const operation = makeOperation({ serverId: randomUUID(), availableAt: now.toISOString(), createdAt: now.toISOString() });
  const operations = new Map([[operation.id, structuredClone(operation)]]);
  const { queue } = createQueue(operations, { queue: { heartbeatIntervalMs: 5 } });
  let lockedDuringExecution;
  assert.equal(await queue.processNext("worker-heartbeat", async () => {
    await new Promise((resolve) => setTimeout(resolve, 20));
    lockedDuringExecution = operations.get(operation.id).lockedAt;
    return {
      status: "succeeded",
      result: "{}",
      audit: { operationId: operation.operationId, serverId: operation.serverId, verified: true },
    };
  }, now), true);
  assert.notEqual(lockedDuringExecution, now.toISOString());
  assert.equal(operations.get(operation.id).status, "succeeded");
});
