import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";
import { attachOperationQueueStorage } from "./helpers/operation-queue-storage.mjs";
import { createInMemoryOperationLedger } from "./helpers/operation-ledger.mjs";

Object.assign(process.env, {
  NODE_ENV: "test",
  PUBLIC_URL: "http://localhost:5173",
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
  CRITICAL_OPERATION_APPROVALS: "2",
});

const { config } = await import("../dist/config.js");
const { InfrastructureService } = await import("../dist/services/infrastructure-service.js");
const { encryptSecret } = await import("../dist/crypto.js");
const { operationCatalog, operationCatalogIntegrity, parseControlledOperationParams, verifyOperationCatalogIntegrity, getOperationDefinition } = await import("../dist/operations/catalog.js");
const { operationMetadata, operationRequiredApprovals, operationWarnings } = await import("../dist/operations/catalog-metadata.js");
const { runbookCatalog, runbookCatalogIntegrity, findRunbook } = await import("../dist/operations/runbooks.js");
const { sendWebhookNotifications, validWebhookUrls } = await import("../dist/notifications.js");

function createEngineHarness(realtime) {
  const requester = { id: randomUUID(), email: "req@engine.test", displayName: "Solicitante", role: "operator", provider: "local", allowedServerIds: null, permissionOverrides: {} };
  const approver1 = { id: randomUUID(), email: "app1@engine.test", displayName: "Aprobador Uno", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
  const approver2 = { id: randomUUID(), email: "app2@engine.test", displayName: "Aprobador Dos", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
  const reader = { id: randomUUID(), email: "reader@engine.test", displayName: "Lector", role: "reader", provider: "local", allowedServerIds: null, permissionOverrides: {} };
  const server = {
    id: randomUUID(),
    name: "Windows Engine",
    host: "windows.engine.test",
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
    async getOperation(id, filter = {}) {
      const operation = operations.get(id);
      if (!operation) return null;
      if (filter.requestedBy && operation.requestedBy !== filter.requestedBy) return null;
      if (filter.allowedServerIds !== null && filter.allowedServerIds !== undefined && !filter.allowedServerIds.includes(operation.serverId)) return null;
      return structuredClone(operation);
    },
    async listOperations(filter = {}) {
      return [...operations.values()]
        .filter((operation) => !filter.requestedBy || operation.requestedBy === filter.requestedBy)
        .filter((operation) => filter.allowedServerIds === null || filter.allowedServerIds === undefined || filter.allowedServerIds.includes(operation.serverId))
        .map((operation) => structuredClone(operation));
    },
    async listOperationWindows() { return []; },
    async createOperation(input) {
      const id = randomUUID();
      const now = new Date().toISOString();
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
        requiredApprovals: input.requiredApprovals ?? 1,
        approvalCount: 0,
        approverIds: [],
        availableAt: now,
        lastError: null,
        lockedAt: null,
        workerId: null,
        breakGlass: input.breakGlass === true,
      };
      operations.set(id, operation);
      return structuredClone(operation);
    },
    async addAudit(actorId, eventType, targetType, targetId, details) {
      audits.push({ actorId, eventType, targetType, targetId, details });
    },
  };
  attachOperationQueueStorage(repository, operations);
  let powerAction = null;
  let powerScheduledAt = null;
  const connector = {
    capabilities: ["windows.power", "inventory"],
    async getWindowsDetails() {
      return { supported: false, os: null, hardware: null, bios: null, licensing: [], physicalDisks: [] };
    },
    async getScheduledPowerAction() {
      return { scheduled: powerAction !== null, action: powerAction, scheduledAt: powerScheduledAt };
    },
    async schedulePowerAction(_server, _credentials, input) {
      powerAction = input.action;
      powerScheduledAt = "2026-12-27T01:00:00.000Z";
      return { scheduled: true, action: powerAction, scheduledAt: powerScheduledAt };
    },
    async cancelScheduledPowerAction() {
      powerAction = null;
      powerScheduledAt = null;
      return { scheduled: false, action: null, scheduledAt: null };
    },
  };
  const service = new InfrastructureService(repository, { winrm: connector, ssh: connector }, createInMemoryOperationLedger(operations), realtime);
  return { requester, approver1, approver2, reader, server, operations, audits, repository, service, connector };
}

test("catálogo: metadatos completos, ejemplos válidos, integridad y runbooks versionados", () => {
  const ids = new Set();
  for (const operation of operationCatalog) {
    assert.equal(ids.has(operation.id), false, `Operación duplicada ${operation.id}`);
    ids.add(operation.id);
    const metadata = operationMetadata(operation);
    assert.ok(metadata.warnings.length > 0, `${operation.id} debe exponer advertencias`);
    assert.ok(metadata.examples.length > 0, `${operation.id} debe exponer ejemplos`);
    assert.ok(metadata.requiredApprovals >= 1 && metadata.requiredApprovals <= 5);
    assert.ok(metadata.maxOutputBytes >= 512 && metadata.maxOutputBytes <= 262_144);
    assert.equal(typeof metadata.idempotent, "boolean");
    if (operation.id === "windows.scheduled_task.run" || operation.id === "windows.iis.app_pool.recycle") {
      assert.equal(metadata.idempotent, false);
    }
    for (const example of metadata.examples) {
      const parsed = parseControlledOperationParams(operation, example);
      assert.equal(parsed.success, true, `Ejemplo inválido en ${operation.id}: ${parsed.success ? "" : parsed.message}`);
    }
    if (operation.risk === "change_critical") {
      assert.ok(metadata.requiredApprovals >= 2, `${operation.id} crítica debe pedir aprobación múltiple`);
    }
    if (!operation.supportsRollback) {
      assert.ok(metadata.warnings.some((warning) => /Sin rollback automático/.test(warning)), `${operation.id} debe advertir falta de rollback`);
    }
    if (operation.secretParams?.length) {
      assert.ok(metadata.warnings.some((warning) => /secretos/i.test(warning)), `${operation.id} debe advertir parámetros secretos`);
    }
  }
  assert.equal(operationRequiredApprovals({ risk: "change_critical", requiredApprovals: 3 }), 3);
  assert.equal(operationRequiredApprovals({ risk: "change_critical", requiredApprovals: 99 }), 5);
  assert.equal(operationRequiredApprovals({ risk: "change_reversible" }), 1);
  assert.ok(operationWarnings({ risk: "change_critical", requiresApproval: true, supportsRollback: true, timeoutMs: 120_000 }).some((warning) => /120 s/.test(warning)));

  assert.equal(operationCatalogIntegrity.algorithm, "sha256");
  assert.match(operationCatalogIntegrity.digest, /^[0-9a-f]{64}$/);
  verifyOperationCatalogIntegrity(operationCatalogIntegrity.digest.toUpperCase());
  assert.throws(() => verifyOperationCatalogIntegrity("0".repeat(64)), /no coincide/);
  assert.throws(() => verifyOperationCatalogIntegrity("no-es-hash"), /64 caracteres/);

  const runbookIds = new Set();
  for (const runbook of runbookCatalog) {
    assert.equal(runbookIds.has(runbook.id), false, `Runbook duplicado ${runbook.id}`);
    runbookIds.add(runbook.id);
    assert.equal(runbook.approved, true);
    assert.ok(Number.isInteger(runbook.version) && runbook.version >= 1);
    assert.ok(runbook.approvedByRole && runbook.approvedAt && runbook.warnings.length > 0);
    assert.ok(runbook.steps.length > 0);
    for (const step of runbook.steps) {
      const operation = getOperationDefinition(step.operationId);
      assert.ok(operation, `Runbook ${runbook.id} referencia operación inexistente`);
      assert.equal(operation.secretParams?.length ?? 0, 0);
      const parsed = parseControlledOperationParams(operation, step.params);
      assert.equal(parsed.success, true, `Paso inválido en runbook ${runbook.id}: ${parsed.success ? "" : parsed.message}`);
    }
  }
  assert.ok(findRunbook("scheduled-maintenance-restart", 1));
  assert.equal(findRunbook("scheduled-maintenance-restart", 99), null);
  assert.match(runbookCatalogIntegrity.digest, /^[0-9a-f]{64}$/);
});

test("aprobación múltiple: exige aprobadores distintos, audita progreso y referencia auditoría en resultado", async () => {
  const harness = createEngineHarness();
  const requested = await harness.service.requestOperation(harness.requester, {
    operationId: "windows.power.control",
    serverId: harness.server.id,
    params: { action: "restart", delaySeconds: 60 },
    justification: "Reinicio programado de mantenimiento",
    ticket: "INC-ENGINE-1",
  });
  assert.equal(requested.status, "pending");
  assert.equal(requested.requiredApprovals, 2);
  assert.equal(requested.approvalCount, 0);
  assert.deepEqual(requested.approverIds, []);
  const plan = JSON.parse(requested.planJson);
  assert.equal(plan.requiredApprovals, 2);
  assert.ok(plan.warnings.length > 0);
  assert.deepEqual(plan.impact, { before: "idle", requested: "restart" });

  const first = await harness.service.approveOperation(harness.approver1, requested.id);
  assert.equal(first.status, "pending");
  assert.equal(first.approvalCount, 1);
  assert.deepEqual(first.approverIds, [harness.approver1.id]);
  assert.ok(harness.audits.some((event) => event.eventType === "operation.approval.recorded" && event.targetId === requested.id && event.details.approvalCount === 1));

  await assert.rejects(
    () => harness.service.approveOperation(harness.approver1, requested.id),
    /ya aprobó esta solicitud/,
  );
  await assert.rejects(
    () => harness.service.approveOperation({ ...harness.requester, role: "admin" }, requested.id),
    /no puede aprobarlo/,
  );

  const second = await harness.service.approveOperation(harness.approver2, requested.id);
  assert.equal(second.status, "queued");
  assert.equal(second.approvalCount, 2);
  assert.deepEqual(second.approverIds, [harness.approver1.id, harness.approver2.id]);
  assert.ok(harness.audits.some((event) => event.eventType === "operation.approved" && event.targetId === requested.id && event.details.approvalCount === 2));

  assert.equal(await harness.service.processNextQueuedOperation("engine-worker"), true);
  const finished = await harness.service.getOperation(harness.approver2, requested.id);
  assert.equal(finished.status, "succeeded");
  const result = JSON.parse(finished.result);
  assert.equal(result.auditRef, `operation:${requested.id}`);
  assert.equal(result.status, "succeeded");
  assert.equal(result.verified, true);
  assert.equal(result.truncated, false);
  assert.equal(typeof result.summary, "string");
  assert.deepEqual(result.changes, { before: "idle", requested: "restart", observed: "restart" });
  assert.ok(harness.audits.some((event) => event.eventType === "operation.succeeded" && event.targetId === requested.id));
});

test("tiempo real: publica el ciclo completo de una operación con servidor, solicitante y estados", async () => {
  const { RealtimeHub } = await import("../dist/realtime/hub.js");
  const realtime = new RealtimeHub();
  const events = [];
  realtime.subscribe(() => true, (event) => events.push(event));
  const harness = createEngineHarness(realtime);
  const requested = await harness.service.requestOperation(harness.requester, {
    operationId: "windows.power.control",
    serverId: harness.server.id,
    params: { action: "restart", delaySeconds: 60 },
    justification: "Validación de eventos de operación",
    ticket: "INC-RT-1",
  });
  await harness.service.approveOperation(harness.approver1, requested.id);
  await harness.service.approveOperation(harness.approver2, requested.id);
  assert.equal(await harness.service.processNextQueuedOperation("engine-worker"), true);
  const operationEvents = events.filter((event) => event.topic === "operations");
  assert.deepEqual(operationEvents.map((event) => event.type), [
    "operation.requested",
    "operation.approval.recorded",
    "operation.approved",
    "operation.running",
    "operation.succeeded",
  ]);
  for (const event of operationEvents) {
    assert.equal(event.serverId, harness.server.id);
    assert.equal(event.resourceId, requested.id);
    assert.equal(event.requestedBy, harness.requester.id);
    assert.equal(event.payload.requestedBy, harness.requester.id);
    assert.equal(event.payload.operationType, "windows.power.control");
  }
  assert.equal(operationEvents[0].payload.status, "pending");
  assert.equal(operationEvents[1].payload.approvalCount, 1);
  assert.equal(operationEvents[2].payload.status, "queued");
  assert.equal(operationEvents[3].payload.status, "running");
  assert.equal(operationEvents[4].payload.status, "succeeded");
  assert.equal(operationEvents[0].actorId, harness.requester.id);
  assert.equal(operationEvents[1].actorId, harness.approver1.id);
});

test("bloqueo por recurso: evita solicitudes activas sobre el mismo recurso y libera al cancelar", async () => {
  const harness = createEngineHarness();
  const input = {
    operationId: "windows.power.control",
    serverId: harness.server.id,
    params: { action: "restart", delaySeconds: 60 },
    justification: "Primera solicitud de reinicio",
    ticket: "INC-LOCK-1",
  };
  const first = await harness.service.requestOperation(harness.requester, input);
  await assert.rejects(
    () => harness.service.requestOperation({ ...harness.requester, id: randomUUID(), email: "other@engine.test", displayName: "Otra" }, { ...input, ticket: "INC-LOCK-2" }),
    /Ya existe una operación activa sobre el mismo recurso/,
  );
  await harness.service.cancelOperation(harness.requester, first.id);
  const retry = await harness.service.requestOperation(harness.requester, { ...input, ticket: "INC-LOCK-3" });
  assert.equal(retry.status, "pending");
});

test("notificaciones: webhooks válidos, fallos aislados y eventos de ciclo de vida", async () => {
  const captured = [];
  const originalFetch = globalThis.fetch;
  const originalUrls = config.notificationWebhookUrls;
  const originalDigest = config.operationCatalogDigest;
  try {
    assert.deepEqual(validWebhookUrls(["https://hooks.example.test/a", "ftp://invalido", "no-url", "http://localhost:8080/b"]), [
      "https://hooks.example.test/a",
      "http://localhost:8080/b",
    ]);
    const partial = await sendWebhookNotifications(
      ["https://ok.example.test/hook", "https://fail.example.test/hook"],
      {
        event: "operation.requested",
        operationId: "op-1",
        operationType: "windows.power.control",
        serverId: "server-1",
        serverName: "Windows",
        status: "pending",
        target: "power:windows",
        summary: "Reinicio",
        approvalCount: 0,
        requiredApprovals: 2,
        actorId: "user-1",
        timestamp: "2026-12-27T00:00:00.000Z",
      },
      async (url) => {
        if (String(url).includes("fail")) throw new Error("destino caído");
        return new Response(null, { status: 204 });
      },
    );
    assert.deepEqual(partial, { attempted: 2, succeeded: 1 });

    config.notificationWebhookUrls = ["https://hooks.example.test/infraops"];
    globalThis.fetch = async (url, init) => {
      captured.push({ url: String(url), body: JSON.parse(String(init?.body ?? "{}")) });
      return new Response(null, { status: 204 });
    };
    const harness = createEngineHarness();
    const requested = await harness.service.requestOperation(harness.requester, {
      operationId: "windows.power.control",
      serverId: harness.server.id,
      params: { action: "restart", delaySeconds: 60 },
      justification: "Reinicio notificado",
      ticket: "INC-NOTIFY-1",
    });
    await harness.service.approveOperation(harness.approver1, requested.id);
    await harness.service.approveOperation(harness.approver2, requested.id);
    await harness.service.processNextQueuedOperation("notify-worker");
    assert.deepEqual(captured.map((item) => item.body.event), [
      "operation.requested",
      "operation.approval.recorded",
      "operation.approved",
      "operation.succeeded",
    ]);
    assert.equal(captured.at(-1).body.status, "succeeded");
    assert.equal(captured.at(-1).body.operationId, requested.id);
    assert.equal(JSON.stringify(captured).includes("fixture-secret"), false);

    config.notificationWebhookUrls = ["https://hooks.example.test/infraops"];
    globalThis.fetch = async () => { throw new Error("webhook no disponible"); };
    const fallbackHarness = createEngineHarness();
    const fallback = await fallbackHarness.service.requestOperation(fallbackHarness.requester, {
      operationId: "windows.power.control",
      serverId: fallbackHarness.server.id,
      params: { action: "shutdown", delaySeconds: 120 },
      justification: "La notificación no debe bloquear",
      ticket: "INC-NOTIFY-2",
    });
    assert.equal(fallback.status, "pending");

    const integrity = await harness.service.getOperationCatalogIntegrity(harness.approver1);
    assert.equal(integrity.pinned, false);
    assert.equal(integrity.matchesPinned, null);
    config.operationCatalogDigest = operationCatalogIntegrity.digest;
    assert.equal((await harness.service.getOperationCatalogIntegrity(harness.approver1)).matchesPinned, true);
    config.operationCatalogDigest = "0".repeat(64);
    assert.equal((await harness.service.getOperationCatalogIntegrity(harness.approver1)).matchesPinned, false);
  } finally {
    config.notificationWebhookUrls = originalUrls;
    config.operationCatalogDigest = originalDigest;
    globalThis.fetch = originalFetch;
  }
});

test("resultado estructurado: acota la salida a maxOutputBytes y marca truncated al exceder el límite", async () => {
  const { serializeOperationResult } = await import("../dist/operations/result.js");
  const smallPayload = {
    operationId: "windows.service.control",
    auditRef: "operation:op-1",
    status: "succeeded",
    summary: "Ejecutar restart sobre servicio \"Spooler\"",
    target: "service:Spooler",
    changes: { before: "running", requested: "running", observed: "running" },
    before: "running",
    requested: "running",
    observed: "running",
    verified: true,
  };
  const small = JSON.parse(serializeOperationResult(smallPayload, 4096));
  assert.equal(small.status, "succeeded");
  assert.equal(small.truncated, false);
  assert.deepEqual(small.changes, smallPayload.changes);
  assert.equal(small.auditRef, "operation:op-1");

  const huge = serializeOperationResult({
    ...smallPayload,
    operationId: "windows.update.install",
    updates: Array.from({ length: 200 }, (_, index) => ({ kb: `KB${1_000_000 + index}`, title: "x".repeat(120) })),
  }, 512);
  assert.ok(Buffer.byteLength(huge, "utf8") <= 512);
  const parsed = JSON.parse(huge);
  assert.equal(parsed.truncated, true);
  assert.equal(parsed.status, "succeeded");
  assert.equal(parsed.operationId, "windows.update.install");
  assert.equal(parsed.auditRef, "operation:op-1");
  assert.equal(parsed.verified, true);
  assert.equal(parsed.updates, undefined);
  assert.equal(parsed.outputLimitBytes, 512);
});

test("verificación de retorno tras reinicio: compara lastBootAt con since y respeta permisos", async () => {
  const harness = createEngineHarness();
  harness.connector.getWindowsDetails = async () => ({
    supported: true,
    os: { lastBootAt: "2026-12-27T10:00:00.000Z" },
  });
  const before = await harness.service.verifyReboot(harness.approver1, harness.server.id, { since: "2026-12-27T09:00:00.000Z" });
  assert.equal(before.supported, true);
  assert.equal(before.rebooted, true);
  assert.equal(before.lastBootAt, "2026-12-27T10:00:00.000Z");
  const after = await harness.service.verifyReboot(harness.approver1, harness.server.id, { since: "2026-12-27T11:00:00.000Z" });
  assert.equal(after.rebooted, false);
  const noSince = await harness.service.verifyReboot(harness.approver1, harness.server.id, {});
  assert.equal(noSince.rebooted, null);
  await assert.rejects(
    () => harness.service.verifyReboot(harness.reader, harness.server.id, { since: "2026-12-27T09:00:00.000Z" }),
  );
  await assert.rejects(
    () => harness.service.verifyReboot(harness.approver1, harness.server.id, { since: "no-es-fecha" }),
  );
  const unsupported = createEngineHarness();
  const response = await unsupported.service.verifyReboot(unsupported.approver1, unsupported.server.id, {});
  assert.equal(response.supported, false);
  assert.equal(response.rebooted, null);
});

test("verificación de retorno tras reinicio Linux usa bootTime del inventario", async () => {
  const harness = createEngineHarness();
  harness.server.os = "linux";
  harness.server.connector = "ssh";
  harness.connector.getLinuxSystemInventory = async () => ({
    supported: true,
    system: { bootTime: "2026-12-29T18:00:00Z" },
  });
  const before = await harness.service.verifyReboot(harness.approver1, harness.server.id, { since: "2026-12-29T17:00:00.000Z" });
  assert.equal(before.supported, true);
  assert.equal(before.rebooted, true);
  assert.equal(before.lastBootAt, "2026-12-29T18:00:00Z");
  const after = await harness.service.verifyReboot(harness.approver1, harness.server.id, { since: "2026-12-29T19:00:00.000Z" });
  assert.equal(after.rebooted, false);
  const noSince = await harness.service.verifyReboot(harness.approver1, harness.server.id, {});
  assert.equal(noSince.rebooted, null);
});
