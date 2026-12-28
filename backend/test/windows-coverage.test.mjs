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
const { encryptSecret } = await import("../dist/crypto.js");
const { WinRmConnector } = await import("../dist/connectors/winrm-connector.js");
const {
  APPROVED_POWERSHELL_SCRIPTS,
  approvedPowerShellCatalogIntegrity,
  approvedPowerShellScriptMetadata,
  getApprovedPowerShellScript,
  parseApprovedPowerShellParams,
} = await import("../dist/approved-powershell.js");
const { getOperationDefinition, parseControlledOperationParams } = await import("../dist/operations/catalog.js");

const GIB = 1024 ** 3;
const operator = { id: randomUUID(), email: "op@coverage.test", displayName: "Operador", role: "operator", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const reader = { id: randomUUID(), email: "reader@coverage.test", displayName: "Lector", role: "reader", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const server = {
  id: randomUUID(),
  name: "Windows Coverage",
  host: "windows.coverage.test",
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

test("PowerShell aprobado: catálogo firmado, versionado y con parámetros validados", () => {
  assert.ok(APPROVED_POWERSHELL_SCRIPTS.length >= 3);
  assert.match(approvedPowerShellCatalogIntegrity.digest, /^[0-9a-f]{64}$/);
  const ids = new Set();
  for (const script of APPROVED_POWERSHELL_SCRIPTS) {
    assert.equal(ids.has(script.id), false);
    ids.add(script.id);
    assert.ok(Number.isInteger(script.version) && script.version >= 1);
    assert.equal(script.approvedByRole, "root");
    assert.match(script.scriptHash, /^[0-9a-f]{64}$/);
    assert.match(script.signature, /^sha256:[0-9a-f]{64}$/);
    const metadata = approvedPowerShellScriptMetadata(script);
    assert.equal("script" in metadata, false);
    assert.equal(metadata.paramsSchema.type, "object");
    if (script.id === "windows.performance.snapshot") {
      assert.equal(metadata.paramsSchema.properties.topProcesses.default, 5);
      assert.equal((metadata.paramsSchema.required ?? []).includes("topProcesses"), false);
    }
  }
  assert.ok(getApprovedPowerShellScript("windows.service.dependencies"));
  assert.equal(getApprovedPowerShellScript("no.existe"), null);

  const proxyScript = getApprovedPowerShellScript("windows.network.proxy");
  assert.match(proxyScript.script, /Nls\\CodePage/);
  assert.match(proxyScript.script, /StandardOutputEncoding/);

  const serviceScript = getApprovedPowerShellScript("windows.service.dependencies");
  assert.equal(parseApprovedPowerShellParams(serviceScript, { serviceName: "Spooler" }).success, true);
  assert.equal(parseApprovedPowerShellParams(serviceScript, { serviceName: "Spooler; Remove-Item C:\\" }).success, false);
  const perfScript = getApprovedPowerShellScript("windows.performance.snapshot");
  const parsed = parseApprovedPowerShellParams(perfScript, {});
  assert.equal(parsed.success, true);
  assert.equal(parsed.params.topProcesses, 5);
  assert.equal(parseApprovedPowerShellParams(perfScript, { topProcesses: 99 }).success, false);
});

test("PowerShell aprobado: servicio valida permiso, parámetros, salida acotada y audita", async () => {
  const audits = [];
  const calls = [];
  const repository = {
    async getServer(id) { return id === server.id ? { ...server } : null; },
    async addAudit(actorId, eventType, targetType, targetId, details) { audits.push({ actorId, eventType, targetType, targetId, details }); },
  };
  const connector = {
    capabilities: ["diagnostics", "windows.approved_powershell"],
    async runApprovedPowerShell(_server, _credentials, request) {
      calls.push(request);
      if (request.scriptId === "windows.performance.snapshot") {
        return { scriptId: request.scriptId, result: { topProcesses: [{ name: "System", id: 4 }], blob: "x".repeat(40000) } };
      }
      return { scriptId: request.scriptId, result: { ok: true } };
    },
  };
  const service = new InfrastructureService(repository, { winrm: connector, ssh: connector });
  const listed = await service.listApprovedPowerShellScripts(operator);
  assert.equal(listed.scripts.length, APPROVED_POWERSHELL_SCRIPTS.length);
  assert.ok(listed.scripts.every((entry) => !("script" in entry) && entry.signature.startsWith("sha256:")));

  const truncated = await service.runApprovedPowerShellScript(operator, server.id, { scriptId: "windows.performance.snapshot", params: { topProcesses: 5 } });
  assert.equal(truncated.truncated, true);
  assert.equal(truncated.result, null);
  assert.equal(truncated.outputLimitBytes, 32_768);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].params.topProcesses, 5);
  assert.ok(audits.some((event) => event.eventType === "server.diagnostic.operation" && event.details.operation === "powershell.approved" && event.details.scriptId === "windows.performance.snapshot"));

  await assert.rejects(() => service.listApprovedPowerShellScripts(reader), /No tienes permiso/);
  await assert.rejects(() => service.runApprovedPowerShellScript(operator, server.id, { scriptId: "no.existe" }), /Script aprobado no encontrado/);
  await assert.rejects(() => service.runApprovedPowerShellScript(operator, server.id, { scriptId: "windows.performance.snapshot", params: { topProcesses: 99 } }), /expected number to be <=20|menor|<=/);
});

test("WinRM: script aprobado verifica firma y usa el modo fijo; volumen y restore point normalizan estado", async () => {
  const calls = [];
  const connector = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    calls.push({ mode, extra });
    if (mode === "approvedPowerShell") return { scriptId: extra.scriptId, result: { ok: true } };
    if (mode === "windowsVolumeCreationState") return { driveLetter: "D", volumeExists: false, diskNumber: 1, diskExists: true, diskSizeBytes: 100 * GIB, diskAllocatedBytes: 20 * GIB, diskFreeBytes: 80 * GIB, partitionStyle: "GPT" };
    if (mode === "createWindowsVolume") return { driveLetter: "D", volumeExists: true, volumeSizeBytes: 10, fileSystem: "NTFS", diskNumber: 1, diskExists: true, diskSizeBytes: 100 * GIB, diskAllocatedBytes: 20 * GIB, diskFreeBytes: 80 * GIB, partitionStyle: "GPT" };
    if (mode === "windowsRestorePointState") return { supported: true, description: extra.description, exists: false };
    if (mode === "createWindowsRestorePoint") return { supported: true, description: extra.description, exists: true, sequenceNumber: 7, createdAt: "2026-12-28T00:00:00.000Z" };
    return null;
  });
  const credentials = { username: "fixture", password: "fixture" };
  const proxy = getApprovedPowerShellScript("windows.network.proxy");
  const result = await connector.runApprovedPowerShell(server, credentials, {
    scriptId: proxy.id,
    script: proxy.script,
    scriptHash: proxy.scriptHash,
    params: {},
  });
  assert.deepEqual(result, { scriptId: proxy.id, result: { ok: true } });
  assert.equal(calls.at(-1).mode, "approvedPowerShell");
  await assert.rejects(
    () => connector.runApprovedPowerShell(server, credentials, { scriptId: proxy.id, script: `${proxy.script}\nWrite-Output hacked`, scriptHash: proxy.scriptHash, params: {} }),
    /no coincide con su firma/,
  );

  const volumeState = await connector.getWindowsVolumeCreationState(server, credentials, 1, "d:");
  assert.equal(volumeState.driveLetter, "D");
  assert.equal(volumeState.volumeExists, false);
  assert.equal(volumeState.diskFreeBytes, 80 * GIB);
  const createdVolume = await connector.createWindowsVolume(server, credentials, { diskNumber: 1, driveLetter: "d", sizeBytes: 10 * GIB, fileSystem: "NTFS" });
  assert.equal(createdVolume.volumeExists, true);
  assert.equal(createdVolume.fileSystem, "NTFS");

  const restore = await connector.getWindowsRestorePointState(server, credentials, "Antes de parche");
  assert.equal(restore.exists, false);
  const createdRestore = await connector.createWindowsRestorePoint(server, credentials, "Antes de parche");
  assert.equal(createdRestore.exists, true);
  assert.equal(createdRestore.sequenceNumber, 7);
});

test("operaciones Windows: crear volumen y crear punto de restauración validan precondiciones y aplican", async () => {
  const volumeOp = getOperationDefinition("windows.volume.create");
  const restoreOp = getOperationDefinition("windows.restore_point.create");
  assert.ok(volumeOp && restoreOp);
  assert.equal(volumeOp.risk, "change_critical");
  assert.equal(volumeOp.supportsRollback, false);
  assert.equal(restoreOp.risk, "change_critical");
  assert.equal(restoreOp.supportsRollback, false);

  const parsedVolume = parseControlledOperationParams(volumeOp, { diskNumber: 1, driveLetter: "d:", sizeGB: 10 });
  assert.equal(parsedVolume.success, true);
  assert.equal(parsedVolume.params.driveLetter, "D");
  assert.equal(parsedVolume.params.fileSystem, "NTFS");
  assert.equal(parseControlledOperationParams(volumeOp, { diskNumber: 1, driveLetter: "C", sizeGB: 10 }).success, true);

  const volumeCalls = [];
  const volumeConnector = {
    async getWindowsVolumeCreationState() {
      return volumeCalls.some((call) => call === "create")
        ? { driveLetter: "D", volumeExists: true, volumeSizeBytes: 10 * GIB, fileSystem: "NTFS", diskNumber: 1, diskExists: true, diskSizeBytes: 100 * GIB, diskAllocatedBytes: 20 * GIB, diskFreeBytes: 80 * GIB, partitionStyle: "GPT" }
        : { driveLetter: "D", volumeExists: false, volumeSizeBytes: null, fileSystem: null, diskNumber: 1, diskExists: true, diskSizeBytes: 100 * GIB, diskAllocatedBytes: 20 * GIB, diskFreeBytes: 80 * GIB, partitionStyle: "GPT" };
    },
    async createWindowsVolume(_server, _credentials, input) {
      volumeCalls.push("create");
      return { driveLetter: input.driveLetter, volumeExists: true, volumeSizeBytes: input.sizeBytes, fileSystem: input.fileSystem, diskNumber: input.diskNumber, diskExists: true, diskSizeBytes: 100 * GIB, diskAllocatedBytes: 20 * GIB, diskFreeBytes: 80 * GIB, partitionStyle: "GPT" };
    },
  };
  const context = { connector: volumeConnector, server, credentials: {}, params: parsedVolume.params };
  const before = await volumeOp.readState(context);
  assert.equal(before.value, "absent");
  assert.equal(before.target, "volume:D");
  volumeOp.validateState(before, context);
  await volumeOp.apply(context, volumeOp.requestedValue(context.params), { revert: false });
  const after = await volumeOp.readState(context);
  assert.equal(after.value, "present");
  assert.equal(after.snapshot.fileSystem, "NTFS");

  const existing = { value: "present", target: "volume:D", snapshot: { driveLetter: "D", volumeExists: true, volumeSizeBytes: 10 * GIB, fileSystem: "NTFS", diskNumber: 1, diskExists: true, diskSizeBytes: 100 * GIB, diskAllocatedBytes: 20 * GIB, diskFreeBytes: 80 * GIB, partitionStyle: "GPT" } };
  assert.throws(() => volumeOp.validateState(existing, context), /ya está en uso/);
  const noSpace = { value: "absent", target: "volume:D", snapshot: { driveLetter: "D", volumeExists: false, volumeSizeBytes: null, fileSystem: null, diskNumber: 1, diskExists: true, diskSizeBytes: 100 * GIB, diskAllocatedBytes: 99 * GIB, diskFreeBytes: 1 * GIB, partitionStyle: "GPT" } };
  assert.throws(() => volumeOp.validateState(noSpace, context), /espacio libre suficiente/);
  const systemLetter = { ...context, params: { ...context.params, driveLetter: "C" } };
  assert.throws(() => volumeOp.validateState(before, systemLetter), /letra de unidad reservada/);

  const parsedRestore = parseControlledOperationParams(restoreOp, { description: "Antes de mantenimiento" });
  assert.equal(parsedRestore.success, true);
  let restoreCreated = false;
  const restoreConnector = {
    async getWindowsRestorePointState() {
      return restoreCreated
        ? { supported: true, description: "Antes de mantenimiento", exists: true, sequenceNumber: 42, createdAt: "2026-12-28T00:00:00.000Z" }
        : { supported: true, description: "Antes de mantenimiento", exists: false, sequenceNumber: null, createdAt: null };
    },
    async createWindowsRestorePoint() {
      restoreCreated = true;
      return { supported: true, description: "Antes de mantenimiento", exists: true, sequenceNumber: 42, createdAt: "2026-12-28T00:00:00.000Z" };
    },
  };
  const restoreContext = { connector: restoreConnector, server, credentials: {}, params: parsedRestore.params };
  const restoreBefore = await restoreOp.readState(restoreContext);
  restoreOp.validateState(restoreBefore, restoreContext);
  await restoreOp.apply(restoreContext, restoreOp.requestedValue(restoreContext.params), { revert: false });
  const restoreAfter = await restoreOp.readState(restoreContext);
  assert.equal(restoreAfter.value, "present");
  assert.equal(restoreOp.resultExtras(restoreAfter).sequenceNumber, 42);
  assert.throws(
    () => restoreOp.validateState({ value: "absent", target: "restore_point:x", snapshot: { supported: false, description: "x", exists: false, sequenceNumber: null, createdAt: null } }, restoreContext),
    /System Restore no está disponible/,
  );
});
