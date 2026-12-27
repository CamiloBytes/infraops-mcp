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

const { validateNetworkProbe } = await import("../dist/network-probe.js");
const { SshConnector } = await import("../dist/connectors/ssh-connector.js");
const { WinRmConnector } = await import("../dist/connectors/winrm-connector.js");
const { InfrastructureService } = await import("../dist/services/infrastructure-service.js");
const { encryptSecret } = await import("../dist/crypto.js");

test("diagnóstico de red: valida destino, modo y puerto sin permitir inyección", () => {
  assert.deepEqual(validateNetworkProbe({ mode: "ping", target: " example.com " }), { mode: "ping", target: "example.com", port: null });
  assert.deepEqual(validateNetworkProbe({ mode: "dns", target: "2001:4860:4860::8888" }), { mode: "dns", target: "2001:4860:4860::8888", port: null });
  assert.deepEqual(validateNetworkProbe({ mode: "tcp", target: "10.0.0.8", port: 443 }), { mode: "tcp", target: "10.0.0.8", port: 443 });
  assert.deepEqual(validateNetworkProbe({ mode: "traceroute", target: "example.com" }), { mode: "traceroute", target: "example.com", port: null });
  assert.throws(() => validateNetworkProbe({ mode: "traceroute", target: "example.com", port: 80 }), /Solo la comprobación TCP/);
  assert.throws(() => validateNetworkProbe({ mode: "ping", target: "-c 1 8.8.8.8" }), /destino de red no es válido/);
  assert.throws(() => validateNetworkProbe({ mode: "ping", target: "8.8.8.8; id" }), /destino de red no es válido/);
  assert.throws(() => validateNetworkProbe({ mode: "scan", target: "8.8.8.8" }), /modo de diagnóstico de red no es válido/);
  assert.throws(() => validateNetworkProbe({ mode: "tcp", target: "8.8.8.8" }), /puerto TCP/);
  assert.throws(() => validateNetworkProbe({ mode: "tcp", target: "8.8.8.8", port: 70000 }), /puerto TCP/);
  assert.throws(() => validateNetworkProbe({ mode: "ping", target: "8.8.8.8", port: 443 }), /Solo la comprobación TCP/);
});

test("SSH y WinRM: networkProbe usa comandos estructurados y devuelve resultados normalizados", async () => {
  const commands = [];
  const ssh = new SshConnector(async (_server, _credentials, command) => {
    commands.push(command);
    if (command.startsWith("ping -c 3 -W 2 ")) return "0\n";
    if (command.startsWith("getent ahosts ")) return "93.184.216.34\n2606:2800:220:1:248:1893:25c8:1946\n";
    if (command.includes("/dev/tcp/93.184.216.34/443")) return "0\n";
    if (command.startsWith("if command -v traceroute")) return " 1  192.168.1.1  1.123 ms  1.000 ms\n 2  93.184.216.34  12.345 ms  12.000 ms\n";
    throw new Error(`comando no esperado: ${command}`);
  });
  const server = { host: "linux.example.test", port: 22 };
  const credentials = { username: "fixture", password: "fixture-secret" };

  const ping = await ssh.networkProbe(server, credentials, { mode: "ping", target: "93.184.216.34" });
  assert.equal(ping.success, true);
  assert.equal(ping.mode, "ping");
  const dns = await ssh.networkProbe(server, credentials, { mode: "dns", target: "example.com" });
  assert.deepEqual(dns.addresses, ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]);
  const tcp = await ssh.networkProbe(server, credentials, { mode: "tcp", target: "93.184.216.34", port: 443 });
  assert.equal(tcp.success, true);
  assert.equal(tcp.port, 443);
  const trace = await ssh.networkProbe(server, credentials, { mode: "traceroute", target: "example.com" });
  assert.equal(trace.success, true);
  assert.equal(trace.mode, "traceroute");
  assert.equal(trace.hops?.length, 2);
  assert.match(commands.at(-1), /traceroute -n -m 15 -w 2 -q 1/);
  assert.equal(commands.length, 4);
  await assert.rejects(() => ssh.networkProbe(server, credentials, { mode: "ping", target: "8.8.8.8; reboot" }), /destino de red no es válido/);

  const calls = [];
  const winrm = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    calls.push({ mode, extra });
    if (mode !== "networkProbe") return null;
    if (extra.mode === "ping") return { mode: "ping", target: extra.target, success: true, addresses: [], summary: "Responde a ping" };
    if (extra.mode === "dns") return { mode: "dns", target: extra.target, success: true, addresses: ["1.1.1.1"], summary: "Resolución DNS correcta" };
    if (extra.mode === "traceroute") return { mode: "traceroute", target: extra.target, success: true, addresses: [], hops: ["1 192.168.1.1"], summary: "Trayecto con 1 saltos" };
    return { mode: "tcp", target: extra.target, port: extra.port, success: false, addresses: [], summary: "Puerto no accesible" };
  });
  const winServer = { host: "win.example.test", port: 5986 };
  const winPing = await winrm.networkProbe(winServer, credentials, { mode: "ping", target: "1.1.1.1" });
  assert.equal(winPing.success, true);
  const winDns = await winrm.networkProbe(winServer, credentials, { mode: "dns", target: "example.com" });
  assert.deepEqual(winDns.addresses, ["1.1.1.1"]);
  const winTcp = await winrm.networkProbe(winServer, credentials, { mode: "tcp", target: "example.com", port: 8443 });
  assert.equal(winTcp.success, false);
  assert.equal(winTcp.port, 8443);
  const winTrace = await winrm.networkProbe(winServer, credentials, { mode: "traceroute", target: "example.com" });
  assert.equal(winTrace.success, true);
  assert.deepEqual(winTrace.hops, ["1 192.168.1.1"]);
  assert.deepEqual(calls.map((call) => call.extra.mode), ["ping", "dns", "tcp", "traceroute"]);
  await assert.rejects(() => winrm.networkProbe(winServer, credentials, { mode: "tcp", target: "example.com", port: 0 }), /puerto TCP/);
});

test("servicio: networkProbe exige permiso de diagnóstico, audita y valida parámetros", async () => {
  const serverId = randomUUID();
  const operator = { id: randomUUID(), email: "op@test.local", displayName: "Operador", role: "operator", provider: "local", allowedServerIds: null, permissionOverrides: {} };
  const reader = { id: randomUUID(), email: "reader@test.local", displayName: "Lector", role: "reader", provider: "local", allowedServerIds: null, permissionOverrides: {} };
  const server = {
    id: serverId,
    name: "Linux Probe",
    host: "linux.probe.test",
    os: "linux",
    connector: "ssh",
    port: 22,
    location: "on_premise",
    tags: [],
    fileRoots: [],
    credentialConfigured: true,
    credentialCiphertext: encryptSecret(JSON.stringify({ username: "fixture", password: "fixture-secret" })),
    createdAt: "2026-12-27T00:00:00.000Z",
  };
  const audits = [];
  const repository = {
    async getServer(id) { return id === serverId ? { ...server } : null; },
    async addAudit(actorId, eventType, targetType, targetId, details) {
      audits.push({ actorId, eventType, targetType, targetId, details });
    },
  };
  const connector = {
    capabilities: ["diagnostics"],
    async systemInfo() { return {}; },
    async networkProbe(_server, _credentials, request) {
      return { mode: request.mode, target: request.target, port: request.port ?? null, success: true, addresses: ["10.0.0.5"], summary: "Resolución DNS correcta" };
    },
  };
  const service = new InfrastructureService(repository, { ssh: connector, winrm: connector });
  const result = await service.networkProbe(operator, serverId, { mode: "dns", target: "example.com" });
  assert.deepEqual(result.addresses, ["10.0.0.5"]);
  assert.ok(audits.some((event) => event.eventType === "server.diagnostic.operation" && event.details.operation === "network.probe.dns" && event.details.mode === "dns"));
  const denied = await service.networkProbe(reader, serverId, { mode: "dns", target: "example.com" }).catch((error) => error);
  assert.equal(denied.constructor.name, "AccessError");
  const invalid = await service.networkProbe(operator, serverId, { mode: "ping", target: "example.com; whoami" }).catch((error) => error);
  assert.equal(invalid.constructor.name, "ValidationError");
});

test("exportación de eventos Windows: valida filtros, normaliza y audita", async () => {
  const modes = [];
  const winrm = new WinRmConnector(async (_server, _credentials, mode, extra = {}) => {
    modes.push({ mode, extra });
    if (mode !== "exportEventLog") return null;
    return {
      supported: true,
      source: `eventlog:${extra.logName}`,
      format: extra.format,
      lineCount: 1,
      truncated: false,
      content: '{"time":"2026-12-27T00:00:00.000Z","level":"Error","provider":"Test","id":1,"message":"fallo"}',
    };
  });
  const server = { host: "win.example.test", port: 5986 };
  const credentials = { username: "fixture", password: "fixture-secret" };
  const exported = await winrm.exportEventLog(server, credentials, {
    logName: "Application",
    level: "error",
    since: "2026-12-27T00:00:00.000Z",
    maxEvents: 10,
    format: "jsonl",
  });
  assert.equal(exported.supported, true);
  assert.equal(exported.source, "eventlog:Application");
  assert.equal(exported.lineCount, 1);
  assert.equal(exported.truncated, false);
  assert.deepEqual(modes[0].extra, {
    logName: "Application",
    level: "error",
    since: "2026-12-27T00:00:00.000Z",
    maxEvents: 10,
    format: "jsonl",
  });
  await assert.rejects(() => winrm.exportEventLog(server, credentials, { logName: "Setup", maxEvents: 10, format: "jsonl" }), /registro de eventos/);
  await assert.rejects(() => winrm.exportEventLog(server, credentials, { logName: "Application", maxEvents: 101, format: "jsonl" }), /entre 1 y 100/);
  await assert.rejects(() => winrm.exportEventLog(server, credentials, { logName: "Application", maxEvents: 10, format: "xml" }), /formato/);

  const serverId = randomUUID();
  const operator = { id: randomUUID(), email: "op@test.local", displayName: "Operador", role: "operator", provider: "local", allowedServerIds: null, permissionOverrides: {} };
  const serverRecord = {
    id: serverId,
    name: "Windows Export",
    host: "win.export.test",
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
  const audits = [];
  const repository = {
    async getServer(id) { return id === serverId ? { ...serverRecord } : null; },
    async addAudit(actorId, eventType, targetType, targetId, details) {
      audits.push({ actorId, eventType, targetType, targetId, details });
    },
  };
  const connector = {
    capabilities: ["diagnostics"],
    async exportEventLog(_server, _credentials, request) {
      return { supported: true, source: `eventlog:${request.logName}`, format: request.format, lineCount: 1, truncated: false, content: "linea" };
    },
  };
  const service = new InfrastructureService(repository, { ssh: connector, winrm: connector });
  const serviceExport = await service.windowsEventExport(operator, serverId, { logName: "System" });
  assert.equal(serviceExport.format, "jsonl");
  assert.ok(audits.some((event) => event.eventType === "server.diagnostic.operation" && event.details.operation === "windows.event_export" && event.details.logName === "System"));
});
