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

const { SshConnector } = await import("../dist/connectors/ssh-connector.js");
const { WinRmConnector } = await import("../dist/connectors/winrm-connector.js");
const { connectorCapabilityIds, connectorSupports } = await import("../dist/interfaces/server-connector.js");
const { operationCatalog } = await import("../dist/operations/catalog.js");
const { encryptSecret } = await import("../dist/crypto.js");
const { ConnectorInvocation, adminInvocationPolicy, connectorInvocationPresets, filesInvocationPolicy } = await import("../dist/services/connector-invocation.js");
const { AccessError, ConnectorError, MissingEntityError, ValidationError } = await import("../dist/services/errors.js");

test("conectores: declaran capabilities explícitas y cubren todas las operaciones del catálogo", () => {
  const ssh = new SshConnector();
  const winrm = new WinRmConnector();
  assert.ok(ssh.capabilities.includes("admin"));
  assert.ok(ssh.capabilities.includes("terminal"));
  assert.ok(ssh.capabilities.includes("diagnostics"));
  assert.ok(ssh.capabilities.includes("files"));
  assert.ok(ssh.capabilities.includes("inventory"));
  assert.ok(ssh.capabilities.includes("linux.sysctl"));
  assert.ok(ssh.capabilities.includes("linux.systemd"));
  assert.ok(ssh.capabilities.includes("linux.firewall"));
  assert.ok(ssh.capabilities.includes("linux.package"));
  assert.ok(ssh.capabilities.includes("linux.access"));
  assert.ok(ssh.capabilities.includes("linux.web"));
  assert.ok(ssh.capabilities.includes("linux.power"));
  assert.ok(ssh.capabilities.includes("linux.security"));
  assert.ok(ssh.capabilities.includes("linux.files"));
  assert.ok(ssh.capabilities.includes("linux.storage"));
  assert.ok(ssh.capabilities.includes("linux.network"));
  assert.ok(ssh.capabilities.includes("linux.kernel"));
  assert.ok(ssh.capabilities.includes("linux.cron"));
  assert.ok(ssh.capabilities.includes("linux.logs"));
  assert.ok(ssh.capabilities.includes("linux.backup"));
  assert.ok(ssh.capabilities.includes("linux.apps"));
  assert.ok(ssh.capabilities.includes("linux.tls"));
  assert.ok(ssh.capabilities.every((capability) => connectorCapabilityIds.includes(capability)));
  assert.ok(winrm.capabilities.includes("windows.service"));
  assert.ok(winrm.capabilities.includes("windows.firewall"));
  assert.ok(winrm.capabilities.includes("windows.scheduled_task"));
  assert.ok(winrm.capabilities.includes("windows.iis"));
  assert.ok(winrm.capabilities.includes("windows.identity"));
  assert.ok(winrm.capabilities.includes("windows.process"));
  assert.ok(winrm.capabilities.includes("windows.update"));
  assert.ok(winrm.capabilities.includes("windows.power"));
  assert.ok(winrm.capabilities.includes("windows.registry"));
  assert.ok(winrm.capabilities.includes("windows.vss"));
  assert.ok(winrm.capabilities.includes("windows.approved_powershell"));
  assert.ok(winrm.capabilities.includes("diagnostics"));
  assert.ok(winrm.capabilities.includes("files"));
  assert.ok(winrm.capabilities.includes("inventory"));
  assert.ok(winrm.capabilities.every((capability) => connectorCapabilityIds.includes(capability)));
  assert.equal(ssh.capabilities.some((capability) => capability.startsWith("windows.")), false);
  assert.equal(winrm.capabilities.some((capability) => capability.startsWith("linux.")), false);

  for (const operation of operationCatalog) {
    const expected = operation.connector === "ssh" ? ssh : winrm;
    const opposite = operation.connector === "ssh" ? winrm : ssh;
    assert.ok(connectorSupports(expected, operation.connectorCapability), `${operation.id} requiere ${operation.connectorCapability}`);
    assert.equal(connectorSupports(opposite, operation.connectorCapability), false, `${operation.id} no debe declararse en el conector opuesto`);
  }
  assert.equal(connectorSupports({}, "diagnostics"), false);
  assert.equal(connectorSupports(null, "files"), false);
});

test("SSH: el ejecutor inyectado atraviesa diagnóstico y archivos sin abrir sockets", async () => {
  const commands = [];
  const connector = new SshConnector(async (_server, _credentials, command) => {
    commands.push(command);
    return "";
  });
  const server = {
    id: randomUUID(),
    name: "Linux Fake",
    host: "linux.fake.test",
    os: "linux",
    connector: "ssh",
    port: 22,
    location: "on_premise",
    tags: [],
    fileRoots: [],
    credentialConfigured: true,
    createdAt: new Date(0).toISOString(),
  };
  const credentials = { username: "fixture", password: "fixture", hostFingerprint: "SHA256:fixture" };

  await connector.checkConnection(server, credentials);
  assert.deepEqual(await connector.listShares(server, credentials), []);
  assert.deepEqual(await connector.listCertificates(server, credentials), []);
  await connector.systemInfo(server, credentials).catch(() => undefined);
  await connector.networkInfo(server, credentials).catch(() => undefined);
  await connector.listDirectory(server, credentials, { root: "/var/www", path: "/var/www", limit: 10 }).catch(() => undefined);

  assert.ok(commands.includes("hostname"));
  assert.ok(commands.some((command) => command.includes("testparm")));
  assert.ok(commands.some((command) => command.includes("find /etc/ssl")));
  assert.ok(commands.some((command) => command.includes("uname") || command.includes("hostname")));
  assert.ok(commands.some((command) => command.includes("ip address") || command.includes("ip route") || command.includes("resolv.conf")));
  assert.ok(commands.some((command) => command.includes("ls -la") || command.includes("find")));
});

function createInvocationHarness(connectorOverrides = {}) {
  const server = {
    id: randomUUID(),
    name: "Linux Invocation",
    host: "linux.invocation.test",
    os: "linux",
    connector: "ssh",
    port: 22,
    location: "on_premise",
    tags: [],
    fileRoots: [],
    credentialConfigured: true,
    credentialCiphertext: encryptSecret(JSON.stringify({ username: "fixture", password: "fixture-secret" })),
    createdAt: new Date(0).toISOString(),
  };
  const audits = [];
  const repository = {
    async getServer(id) { return id === server.id ? server : null; },
    async addAudit(actorId, eventType, targetType, targetId, details) {
      audits.push({ actorId, eventType, targetType, targetId, details });
    },
  };
  const connector = {
    capabilities: ["diagnostics", "files", "admin"],
    async systemInfo(_server, credentials) {
      assert.equal(credentials.password, "fixture-secret");
      return { hostname: "ok" };
    },
    ...connectorOverrides,
  };
  const invocation = new ConnectorInvocation(repository, { ssh: connector, winrm: {} });
  const operator = { id: randomUUID(), email: "op@test.local", displayName: "Operador", role: "operator", provider: "local", allowedServerIds: null, permissionOverrides: {} };
  const admin = { id: randomUUID(), email: "admin@test.local", displayName: "Admin", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
  const reader = { id: randomUUID(), email: "reader@test.local", displayName: "Lector", role: "reader", provider: "local", allowedServerIds: null, permissionOverrides: {} };
  return { server, audits, connector, invocation, operator, admin, reader };
}

test("invocación unificada: autoriza, valida capability declarada, ejecuta y audita éxito/denegación/fallo", async () => {
  const harness = createInvocationHarness();
  const { invocation, operator, reader, server, audits, connector } = harness;

  const result = await invocation.invoke(
    operator,
    server.id,
    connectorInvocationPresets.diagnostic,
    "system.info",
    { custom: 1 },
    async (resolvedConnector, resolvedServer, credentials, details) => {
      assert.equal(resolvedConnector, connector);
      assert.equal(resolvedServer.id, server.id);
      assert.equal(credentials.username, "fixture");
      details.custom = 2;
      return resolvedConnector.systemInfo(resolvedServer, credentials);
    },
  );
  assert.deepEqual(result, { hostname: "ok" });
  const success = audits.at(-1);
  assert.equal(success.eventType, "server.diagnostic.operation");
  assert.equal(success.targetType, "server");
  assert.equal(success.targetId, server.id);
  assert.equal(success.details.operation, "system.info");
  assert.equal(success.details.outcome, "succeeded");
  assert.equal(success.details.connector, "ssh");
  assert.equal(success.details.custom, 2);
  assert.equal(typeof success.details.durationMs, "number");

  let actionCalled = false;
  await assert.rejects(
    () => invocation.invoke(reader, server.id, connectorInvocationPresets.diagnostic, "system.info", {}, async () => {
      actionCalled = true;
      return null;
    }),
    AccessError,
  );
  assert.equal(actionCalled, false);
  const denied = audits.at(-1);
  assert.equal(denied.eventType, "server.diagnostic.denied");
  assert.equal(denied.details.outcome, "denied");

  const missingFiles = createInvocationHarness({ capabilities: ["diagnostics"] });
  let missingActionCalled = false;
  await assert.rejects(
    () => missingFiles.invocation.invoke(missingFiles.operator, missingFiles.server.id, { ...connectorInvocationPresets.files, permission: "servers:files:read" }, "files.list", {}, async () => {
      missingActionCalled = true;
      return null;
    }),
    /El conector no admite operaciones de archivos/,
  );
  assert.equal(missingActionCalled, false);
  assert.equal(missingFiles.audits.at(-1).eventType, "server.files.failed");

  await assert.rejects(
    () => invocation.invoke(operator, server.id, connectorInvocationPresets.diagnostic, "system.info", {}, async () => {
      throw new Error("detalle privado del conector");
    }),
    (error) => error instanceof ConnectorError && error.message === "No se pudo completar la operación de diagnóstico",
  );
  const failed = audits.at(-1);
  assert.equal(failed.eventType, "server.diagnostic.failed");
  assert.doesNotMatch(JSON.stringify(failed.details), /detalle privado/);

  await assert.rejects(() => invocation.authorizeServer(operator, "no-es-uuid", "servers:diagnostics:read"), ValidationError);
  await assert.rejects(() => invocation.authorizeServer(operator, randomUUID(), "servers:diagnostics:read"), MissingEntityError);
  const scoped = { ...operator, allowedServerIds: [] };
  await assert.rejects(() => invocation.authorizeServer(scoped, server.id, "servers:diagnostics:read"), AccessError);
});

test("invocación unificada: política administrativa exige rol, SSH, capability y conserva correlationId", async () => {
  const harness = createInvocationHarness();
  const { invocation, operator, admin, server, audits } = harness;

  await assert.rejects(
    () => invocation.invoke(operator, server.id, adminInvocationPolicy("servers:files:read", true), "files.list", {}, async () => []),
    (error) => error instanceof AccessError && /rol Root o Admin/.test(error.message),
  );
  assert.equal(audits.at(-1).eventType, "server.admin.denied");

  const listed = await invocation.invoke(
    admin,
    server.id,
    adminInvocationPolicy("servers:files:read", true),
    "files.list",
    {},
    async (resolvedConnector, resolvedServer) => {
      assert.equal(resolvedConnector, harness.connector);
      assert.equal(resolvedServer.id, server.id);
      return [{ fileName: "index.html" }];
    },
    "trace-123",
  );
  assert.deepEqual(listed, [{ fileName: "index.html" }]);
  const success = audits.at(-1);
  assert.equal(success.eventType, "server.admin.operation");
  assert.equal(success.details.role, "admin");
  assert.equal(success.details.correlationId, "trace-123");
  assert.equal(success.details.operation, "files.list");

  const filesHarness = createInvocationHarness({ capabilities: ["files"] });
  const filesResult = await filesHarness.invocation.invoke(
    filesHarness.operator,
    filesHarness.server.id,
    filesInvocationPolicy("servers:files:read"),
    "files.list",
    {},
    async () => ["ok"],
  );
  assert.deepEqual(filesResult, ["ok"]);
  assert.equal(filesHarness.audits.at(-1).eventType, "server.files.operation");
  assert.equal(filesHarness.audits.at(-1).details.connector, "ssh");
});
