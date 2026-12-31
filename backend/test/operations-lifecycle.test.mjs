import assert from "node:assert/strict";
import { test } from "node:test";

const {
  getOperationDefinition,
  OperationPreconditionError,
  operationCatalog,
  operationSupportsRollback,
  parseControlledOperationParams,
} = await import("../dist/operations/catalog.js");
const { connectorCapabilityIds } = await import("../dist/interfaces/server-connector.js");

test("catálogo controlado: cada operación expone un lifecycle uniforme y completo", () => {
  assert.equal(operationCatalog.length, 102);
  const ids = operationCatalog.map((operation) => operation.id);
  assert.equal(new Set(ids).size, ids.length);

  for (const operation of operationCatalog) {
    assert.equal(typeof operation.version, "number");
    assert.equal(typeof operation.title, "string");
    assert.equal(typeof operation.description, "string");
    assert.ok(operation.os === "windows" || operation.os === "linux");
    assert.ok(operation.connector === "winrm" || operation.connector === "ssh");
    assert.equal(typeof operation.timeoutMs, "number");
    assert.ok(operation.timeoutMs > 0);
    assert.equal(typeof operation.maxAttempts, "number");
    assert.ok(operation.maxAttempts >= 1);
    assert.equal(typeof operation.supportsRollback, "boolean");
    assert.equal(operationSupportsRollback(operation.id), operation.supportsRollback);
    assert.equal(typeof operation.schema.safeParse, "function");
    assert.equal(typeof operation.summarize, "function");
    assert.ok(typeof operation.connectorCapability === "string" && connectorCapabilityIds.includes(operation.connectorCapability));
    assert.equal(typeof operation.readState, "function");
    assert.equal(typeof operation.requestedValue, "function");
    assert.equal(typeof operation.apply, "function");
  }

  for (const id of ["windows.scheduled_task.run", "windows.iis.app_pool.recycle", "windows.process.terminate", "windows.update.install"]) {
    const operation = getOperationDefinition(id);
    assert.ok(operation);
    assert.equal(operation.supportsRollback, false);
    assert.equal(operation.maxAttempts, 1);
  }
  assert.equal(getOperationDefinition("windows.no.existe"), null);
});

test("lifecycle: parseo normaliza KB a mayúsculas y rechaza entradas inválidas", () => {
  const update = getOperationDefinition("windows.update.install");
  assert.ok(update);
  const parsed = parseControlledOperationParams(update, { kbArticleIds: ["kb5031234", "KB5035678"] });
  assert.equal(parsed.success, true);
  assert.deepEqual(parsed.params.kbArticleIds, ["KB5031234", "KB5035678"]);

  const duplicated = parseControlledOperationParams(update, { kbArticleIds: ["KB5031234", "kb5031234"] });
  assert.equal(duplicated.success, false);
  assert.match(duplicated.message, /No repitas/);

  const unknownField = parseControlledOperationParams(update, { kbArticleIds: ["KB5031234"], extra: true });
  assert.equal(unknownField.success, false);
});

test("lifecycle: valores solicitados compuestos y precondiciones quedan en la operación", () => {
  const firewallUpdate = getOperationDefinition("windows.firewall.rule.update");
  const power = getOperationDefinition("windows.power.control");
  assert.ok(power);
  assert.equal(power.connectorCapability, "windows.power");
  assert.equal(power.risk, "change_critical");
  assert.equal(power.supportsRollback, true);
  assert.equal(power.maxAttempts, 1);
  const powerParams = parseControlledOperationParams(power, { action: "restart" });
  assert.equal(powerParams.success, true);
  assert.equal(powerParams.params.delaySeconds, 60);
  assert.equal(parseControlledOperationParams(power, { action: "restart", delaySeconds: 5 }).success, false);
  const registry = getOperationDefinition("windows.registry.set_value");
  assert.ok(registry);
  assert.equal(registry.connectorCapability, "windows.registry");
  assert.equal(registry.risk, "change_critical");
  assert.equal(registry.supportsRollback, true);
  assert.equal(parseControlledOperationParams(registry, { setting: "clear_pagefile_at_shutdown", enabled: true }).success, true);
  assert.equal(parseControlledOperationParams(registry, { setting: "HKLM\\SAM", enabled: true }).success, false);

  const systemdActive = getOperationDefinition("linux.systemd.unit.set_active");
  const firewallCreate = getOperationDefinition("windows.firewall.rule.create");
  assert.ok(firewallUpdate && systemdActive && firewallCreate);

  assert.equal(firewallUpdate.requestedValue({ ruleName: "Regla", action: "block" }, "allow|any"), "block|any");
  assert.equal(firewallUpdate.requestedValue({ ruleName: "Regla", profile: "private" }, "allow|any"), "allow|private");
  assert.equal(systemdActive.requestedValue({ unitName: "nginx.service", action: "reload" }), true);
  assert.equal(systemdActive.requestedValue({ unitName: "nginx.service", action: "stop" }), false);

  const server = { id: "srv-1", os: "windows", connector: "winrm", port: 5986 };
  const context = { connector: {}, server, credentials: {}, params: { ruleName: "WinRM", action: "block" } };
  const criticalRule = {
    value: "allow|any",
    target: "firewall:WinRM",
    snapshot: {
      name: "WinRM",
      enabled: true,
      direction: "Inbound",
      action: "Allow",
      profile: "Any",
      protocol: "TCP",
      localPort: "5986",
      remoteAddress: "Any",
      program: "Any",
      service: "Any",
      description: "",
    },
  };
  assert.throws(() => firewallUpdate.validateState?.(criticalRule, context), (error) => {
    assert.ok(error instanceof OperationPreconditionError);
    assert.match(error.message, /puerto de acceso crítico/);
    return true;
  });

  assert.throws(
    () => firewallCreate.validateState?.(
      { value: "absent", target: "firewall:Bloqueo" },
      { ...context, params: { ruleName: "Bloqueo", direction: "inbound", action: "block", protocol: "tcp", localPort: "5900-6000", profile: "any" } },
    ),
    /puerto de acceso crítico/,
  );
});

test("lifecycle: windows.service.control espera estados transitorios antes de verificar", async () => {
  const operation = getOperationDefinition("windows.service.control");
  assert.ok(operation);
  const states = ["start pending", "stop pending", "running"];
  let calls = 0;
  const connector = {
    async getWindowsServiceState(_server, _credentials, serviceName) {
      const status = states[Math.min(calls, states.length - 1)];
      calls += 1;
      return { serviceName, status, startMode: "automatic" };
    },
  };
  const state = await operation.readState({
    connector,
    server: { id: "srv-1", os: "windows", connector: "winrm", port: 5986 },
    credentials: {},
    params: { serviceName: "Spooler", action: "restart" },
  });
  assert.equal(state.value, "running");
  assert.equal(state.target, "service:Spooler");
  assert.equal(calls, 3);
});
