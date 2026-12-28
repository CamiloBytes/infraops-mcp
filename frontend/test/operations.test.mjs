import assert from "node:assert/strict";
import { test } from "node:test";

const {
  buildOperationParams,
  initialOperationValues,
  interpretOperation,
  operationActions,
  operationApprovalProgress,
  operationAuditRef,
  operationFieldLabel,
  operationFormFields,
  parseOperationListValue,
  parseOperationParams,
  runConfirmedMutation,
} = await import("../src/operations.ts");

const baseOperation = {
  id: "windows.update.install",
  version: 1,
  title: "Instalar actualizaciones Windows por KB",
  description: "Descripción de prueba",
  os: "windows",
  connector: "winrm",
  permission: "actions:request",
  risk: "change_critical",
  requiresApproval: true,
  supportsDryRun: true,
  timeoutMs: 900_000,
  maxAttempts: 1,
  supportsRollback: false,
  requiredApprovals: 2,
  maxOutputBytes: 16384,
  idempotent: true,
  warnings: ["Requiere aprobación de otra persona antes de ejecutarse."],
  examples: [{ kbArticleIds: ["KB5031234"] }],
  allowed: true,
  paramsSchema: {
    type: "object",
    properties: {
      kbArticleIds: {
        type: "array",
        items: { type: "string", pattern: "^KB\\d{5,8}$" },
        minItems: 1,
        maxItems: 3,
      },
    },
    required: ["kbArticleIds"],
  },
};

test("operations frontend: interpreta plan, resultado, rollback y valores persistidos", () => {
  const pending = interpretOperation({
    id: "op-1",
    operationId: "windows.firewall.rule.set_enabled",
    planJson: JSON.stringify({ summary: "Activar regla", target: "firewall:WinRM", before: false, requested: true, warnings: ["Operación crítica"], requiredApprovals: 2 }),
    result: null,
  });
  assert.equal(pending.summary, "Activar regla");
  assert.equal(pending.plan.target, "firewall:WinRM");
  assert.deepEqual(pending.warnings, ["Operación crítica"]);
  assert.equal(pending.plan.requiredApprovals, 2);
  assert.equal(pending.resultText, "");
  assert.equal(pending.resultKind, "none");

  const failed = interpretOperation({
    id: "op-2",
    operationId: "windows.firewall.rule.set_enabled",
    planJson: "no-json",
    result: JSON.stringify({ error: "No se pudo completar la operación", rollback: "succeeded" }),
  });
  assert.equal(failed.summary, "windows.firewall.rule.set_enabled");
  assert.equal(failed.resultKind, "failed");
  assert.equal(failed.rollback, "succeeded");
  assert.equal(failed.resultText, "No se pudo completar la operación · rollback: succeeded");

  const detailed = interpretOperation({
    id: "op-detail",
    operationId: "windows.service.control",
    planJson: "{}",
    result: JSON.stringify({
      error: "No se pudo completar la operación",
      errorDetail: "El servicio Spooler está en estado start pending",
      rollback: "succeeded",
    }),
  });
  assert.match(detailed.resultText, /start pending/);
  assert.match(detailed.resultText, /rollback: succeeded/);

  const verified = interpretOperation({
    id: "op-3",
    operationId: "linux.sysctl.set",
    planJson: JSON.stringify({ summary: "Cambiar sysctl" }),
    result: JSON.stringify({ verified: true }),
  });
  assert.equal(verified.resultKind, "verified");
  assert.equal(verified.resultText, "Verificado");

  const truncated = interpretOperation({
    id: "op-truncated",
    operationId: "windows.update.install",
    planJson: "{}",
    result: JSON.stringify({ verified: true, truncated: true }),
  });
  assert.equal(truncated.resultText, "Verificado · resultado truncado");

  assert.deepEqual(parseOperationParams({ paramsJson: JSON.stringify({ serviceName: "Spooler", password: "[redacted]" }) }), {
    serviceName: "Spooler",
    password: "[redacted]",
  });
  assert.equal(parseOperationParams({ paramsJson: "no-json" }), null);
  assert.equal(operationAuditRef({ id: "abc", result: JSON.stringify({ auditRef: "operation:abc" }) }), "operation:abc");
  assert.equal(operationAuditRef({ id: "abc", result: null }), "operation:abc");

  const raw = interpretOperation({
    id: "op-4",
    operationId: "linux.sysctl.set",
    planJson: "{}",
    result: "Cancelada",
  });
  assert.equal(raw.resultKind, "raw");
  assert.equal(raw.resultText, "Cancelada");
});

test("operations frontend: acciones permitidas según estado, solicitante y permisos", () => {
  const base = { requestedBy: "user-1", status: "pending" };
  const ownPending = operationActions(base, "user-1", { canApprove: true, canRequest: true });
  assert.deepEqual(ownPending, { approve: false, reject: false, cancel: true, cancelLabel: "Cancelar", retry: false });

  const reviewable = operationActions(base, "approver-1", { canApprove: true, canRequest: false });
  assert.equal(reviewable.approve, true);
  assert.equal(reviewable.reject, true);
  assert.equal(reviewable.cancel, false);
  const alreadyApproved = operationActions({ ...base, approverIds: ["approver-1"] }, "approver-1", { canApprove: true, canRequest: false });
  assert.equal(alreadyApproved.approve, false);
  assert.equal(alreadyApproved.reject, false);

  const queued = operationActions({ ...base, status: "queued" }, "user-1", { canApprove: true, canRequest: true });
  assert.equal(queued.cancel, true);
  assert.equal(queued.cancelLabel, "Cancelar en cola");

  const retry = operationActions({ ...base, status: "failed" }, "user-1", { canApprove: false, canRequest: true });
  assert.equal(retry.retry, true);
  const noRetry = operationActions({ ...base, status: "failed" }, "user-1", { canApprove: false, canRequest: false });
  assert.equal(noRetry.retry, false);
  const finished = operationActions({ ...base, status: "succeeded" }, "user-1", { canApprove: true, canRequest: true });
  assert.equal(finished.approve || finished.cancel || finished.retry, false);
});

test("operations frontend: aprobación parcial muestra aviso y aprobaciones faltantes", () => {
  const partial = operationApprovalProgress({ status: "pending", approvalCount: 1, requiredApprovals: 2 });
  assert.equal(partial.partial, true);
  assert.equal(partial.remaining, 1);
  assert.match(partial.label, /Aprobación parcial 1\/2/);
  assert.match(partial.label, /falta 1 aprobación/);

  const several = operationApprovalProgress({ status: "pending", approvalCount: 1, requiredApprovals: 3 });
  assert.equal(several.partial, true);
  assert.match(several.label, /faltan 2 aprobaciones/);

  const waiting = operationApprovalProgress({ status: "pending", approvalCount: 0, requiredApprovals: 2 });
  assert.equal(waiting.partial, false);
  assert.equal(waiting.remaining, 2);
  assert.equal(waiting.label, "0/2");

  const queued = operationApprovalProgress({ status: "queued", approvalCount: 1, requiredApprovals: 2 });
  assert.equal(queued.partial, false);
});

test("operations frontend: formulario dinámico soporta listas como kbArticleIds", () => {
  const fields = operationFormFields(baseOperation);
  assert.equal(fields.length, 1);
  assert.equal(fields[0].name, "kbArticleIds");
  assert.equal(fields[0].kind, "list");
  assert.equal(fields[0].required, true);
  assert.match(fields[0].hint ?? "", /coma|salto de línea/);
  assert.equal(operationFieldLabel("kbArticleIds"), "Actualizaciones KB");
  assert.equal(operationFieldLabel("customField"), "custom Field");
  assert.deepEqual(initialOperationValues(baseOperation), { kbArticleIds: "" });
  assert.deepEqual(parseOperationListValue(" KB5031234, KB5035678\nkb5031111 "), ["KB5031234", "KB5035678", "kb5031111"]);

  const built = buildOperationParams(baseOperation, { kbArticleIds: "KB5031234, KB5035678" });
  assert.deepEqual(built, { ok: true, params: { kbArticleIds: ["KB5031234", "KB5035678"] } });

  const empty = buildOperationParams(baseOperation, { kbArticleIds: "  " });
  assert.equal(empty.ok, false);
  assert.match(empty.message, /al menos un valor/);

  const delegated = buildOperationParams(baseOperation, { kbArticleIds: "KB1, KB2, KB3, KB4" });
  assert.deepEqual(delegated, { ok: true, params: { kbArticleIds: ["KB1", "KB2", "KB3", "KB4"] } });
});

test("operations frontend: formulario dinámico conserva select, boolean, texto opcional y validaciones", () => {
  const operation = {
    ...baseOperation,
    id: "demo",
    paramsSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["start", "stop"] },
        enabled: { type: "boolean" },
        serviceName: { type: "string", maxLength: 128 },
        optionalList: { type: "array", items: { type: "string" } },
      },
      required: ["serviceName"],
    },
  };
  assert.deepEqual(initialOperationValues(operation), { action: "start", enabled: "true", serviceName: "", optionalList: "" });
  const built = buildOperationParams(operation, {
    action: "stop",
    enabled: "false",
    serviceName: "  Spooler  ",
    optionalList: "",
  });
  assert.deepEqual(built, { ok: true, params: { action: "stop", enabled: false, serviceName: "Spooler" } });
  const withOptional = buildOperationParams(operation, {
    action: "start",
    enabled: "true",
    serviceName: "Spooler",
    optionalList: "uno, dos",
  });
  assert.deepEqual(withOptional, {
    ok: true,
    params: { action: "start", enabled: true, serviceName: "Spooler", optionalList: ["uno", "dos"] },
  });
});

test("operations frontend: formulario dinámico soporta campos numéricos con límites y default", () => {
  const operation = {
    ...baseOperation,
    id: "windows.power.control",
    paramsSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["restart", "shutdown"] },
        delaySeconds: { type: "number", minimum: 30, maximum: 3600, default: 60 },
      },
      required: ["action"],
    },
  };
  const fields = operationFormFields(operation);
  assert.equal(fields.find((field) => field.name === "delaySeconds")?.kind, "number");
  assert.match(fields.find((field) => field.name === "delaySeconds")?.hint ?? "", /30 y 3600/);
  assert.deepEqual(initialOperationValues(operation), { action: "restart", delaySeconds: "60" });
  assert.deepEqual(buildOperationParams(operation, { action: "restart", delaySeconds: "120" }), {
    ok: true, params: { action: "restart", delaySeconds: 120 },
  });
  assert.deepEqual(buildOperationParams(operation, { action: "shutdown", delaySeconds: "" }), {
    ok: true, params: { action: "shutdown" },
  });
  const notNumber = buildOperationParams(operation, { action: "restart", delaySeconds: "abc" });
  assert.equal(notNumber.ok, false);
  assert.match(notNumber.message, /número entero/);
  const deferredToBackendLow = buildOperationParams(operation, { action: "restart", delaySeconds: "5" });
  assert.deepEqual(deferredToBackendLow, { ok: true, params: { action: "restart", delaySeconds: 5 } });
  const deferredToBackendHigh = buildOperationParams(operation, { action: "restart", delaySeconds: "5000" });
  assert.deepEqual(deferredToBackendHigh, { ok: true, params: { action: "restart", delaySeconds: 5000 } });
});

test("operations frontend: runConfirmedMutation unifica confirmar, mutar, avisar y refrescar", async () => {
  const calls = [];
  const result = { status: "succeeded" };
  await runConfirmedMutation({
    confirm: async (options) => { calls.push(["confirm", options.title]); return true; },
    confirmation: { title: "¿Confirmar?", tone: "danger" },
    mutate: async () => { calls.push(["mutate"]); return result; },
    toast: (message, error) => calls.push(["toast", message, error]),
    message: (value) => ({ text: `ok:${value.status}` }),
    refresh: () => calls.push(["refresh"]),
    handleError: (error) => calls.push(["error", error]),
  });
  assert.deepEqual(calls, [
    ["confirm", "¿Confirmar?"],
    ["mutate"],
    ["toast", "ok:succeeded", false],
    ["refresh"],
  ]);

  const cancelled = [];
  await runConfirmedMutation({
    confirm: async () => false,
    confirmation: { title: "cancelar" },
    mutate: async () => { cancelled.push("mutate"); return null; },
    toast: () => cancelled.push("toast"),
    message: () => ({ text: "no" }),
    refresh: () => cancelled.push("refresh"),
    handleError: () => cancelled.push("error"),
  });
  assert.deepEqual(cancelled, []);

  const failed = [];
  await runConfirmedMutation({
    confirm: async () => true,
    confirmation: { title: "fallar" },
    mutate: async () => { throw new Error("fallo"); },
    toast: () => failed.push("toast"),
    message: () => ({ text: "no" }),
    refresh: () => failed.push("refresh"),
    handleError: (error) => failed.push(["error", error instanceof Error ? error.message : String(error)]),
  });
  assert.deepEqual(failed, [["error", "fallo"]]);
});

test("operations frontend: campos writeOnly se renderizan como contraseña y no se recortan", () => {
  const operation = {
    ...baseOperation,
    id: "windows.local_user.create",
    paramsSchema: {
      type: "object",
      properties: {
        userName: { type: "string", minLength: 1, maxLength: 64 },
        password: { type: "string", minLength: 12, maxLength: 128, writeOnly: true, format: "password" },
        description: { type: "string", maxLength: 48 },
      },
      required: ["userName", "password"],
      additionalProperties: false,
    },
  };
  const fields = operationFormFields(operation);
  const passwordField = fields.find((field) => field.name === "password");
  assert.equal(passwordField?.kind, "password");
  assert.equal(passwordField?.required, true);
  assert.match(passwordField?.hint ?? "", /cifra en reposo/);
  assert.equal(operationFieldLabel("userName"), "Usuario local");
  assert.equal(operationFieldLabel("password"), "Contraseña");
  assert.equal(operationFieldLabel("description"), "Descripción");

  const built = buildOperationParams(operation, {
    userName: "operador",
    password: " ClaveSegura-1234! ",
    description: "Cuenta de servicio",
  });
  assert.equal(built.ok, true);
  assert.equal(built.params.password, " ClaveSegura-1234! ");
  assert.equal(built.params.userName, "operador");
  assert.equal(built.params.description, "Cuenta de servicio");
});
