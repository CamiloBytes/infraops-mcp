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

const admin = { id: randomUUID(), email: "admin@iis.test", displayName: "Admin", role: "admin", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const operator = { id: randomUUID(), email: "operator@iis.test", displayName: "Operator", role: "operator", provider: "local", allowedServerIds: null, permissionOverrides: {} };
const reader = { id: randomUUID(), email: "reader@iis.test", displayName: "Reader", role: "reader", provider: "local", allowedServerIds: null, permissionOverrides: {} };

const server = {
  id: randomUUID(),
  name: "Windows IIS",
  host: "windows.iis.test",
  os: "windows",
  connector: "winrm",
  port: 5986,
  location: "on_premise",
  tags: [],
  fileRoots: ["C:\\inetpub", "C:\\Shares"],
  credentialConfigured: true,
  credentialCiphertext: encryptSecret(JSON.stringify({ username: "fixture", password: "fixture-secret" })),
  createdAt: "2026-12-27T00:00:00.000Z",
};

function createHarness() {
  const calls = [];
  const audits = [];
  let iisSupported = true;
  const repository = {
    async getServer(id) { return id === server.id ? { ...server } : null; },
    async addAudit(actorId, eventType, targetType, targetId, details) {
      audits.push({ actorId, eventType, targetType, targetId, details });
    },
  };
  const connector = {
    capabilities: ["files", "inventory"],
    async getIisInventory() {
      calls.push(["inventory"]);
      return {
        supported: iisSupported,
        sites: [
          {
            name: "Default Web Site",
            state: "started",
            physicalPath: "C:\\inetpub\\wwwroot",
            logDirectory: "C:\\inetpub\\logs",
            bindings: [{ protocol: "http", bindingInformation: "*:80:", certificateThumbprint: null, sslFlags: null }],
          },
          {
            name: "Stopped Site",
            state: "stopped",
            physicalPath: "C:\\inetpub\\stopped",
            logDirectory: null,
            bindings: [],
          },
          {
            name: "External Site",
            state: "started",
            physicalPath: "D:\\external",
            logDirectory: null,
            bindings: [],
          },
        ],
        appPools: [{ name: "DefaultAppPool", state: "started", managedRuntimeVersion: "v4.0" }],
        applications: [
          { siteName: "Default Web Site", path: "/app", applicationPool: "DefaultAppPool", physicalPath: "C:\\inetpub\\app", enabledProtocols: "http" },
          { siteName: "Default Web Site", path: "/outside", applicationPool: "DefaultAppPool", physicalPath: "D:\\external-app", enabledProtocols: "http" },
        ],
        virtualDirectories: [
          { siteName: "Default Web Site", path: "/app/files", physicalPath: "C:\\inetpub\\app\\files", applicationPool: "DefaultAppPool" },
          { siteName: "Default Web Site", path: "/external-dir", physicalPath: "D:\\external-dir", applicationPool: "DefaultAppPool" },
        ],
      };
    },
    async createFolder(_server, _credentials, request) {
      calls.push(["createFolder", request]);
      return { path: request.path, summary: "Carpeta creada" };
    },
    async writeTextFile(_server, _credentials, request) {
      calls.push(["writeTextFile", request]);
      return { path: request.path, summary: "Archivo de texto escrito" };
    },
  };
  const service = new InfrastructureService(repository, { winrm: connector, ssh: connector });
  return { calls, audits, repository, connector, service, setIisSupported(value) { iisSupported = value; } };
}

const html = "<!doctype html><html><body>sitio IIS</body></html>";

test("IIS: lista destinos permitidos de sitio, aplicación y directorio virtual", async () => {
  const harness = createHarness();
  const listed = await harness.service.listIisPublishTargets(admin, server.id);
  assert.equal(listed.supported, true);
  assert.deepEqual(listed.targets.map((target) => [target.kind, target.siteName, target.targetPath, target.physicalPath]), [
    ["site", "Default Web Site", "/", "C:\\inetpub\\wwwroot"],
    ["site", "Stopped Site", "/", "C:\\inetpub\\stopped"],
    ["application", "Default Web Site", "/app", "C:\\inetpub\\app"],
    ["virtual_directory", "Default Web Site", "/app/files", "C:\\inetpub\\app\\files"],
  ]);
  assert.equal(listed.targets.find((target) => target.siteName === "Stopped Site").state, "stopped");
  assert.equal(listed.targets.find((target) => target.kind === "application").applicationPool, "DefaultAppPool");
  assert.ok(listed.excluded.some((target) => target.siteName === "External Site" && /fuera de las rutas permitidas/.test(target.reason)));
  assert.ok(listed.excluded.some((target) => target.kind === "application" && target.siteName === "Default Web Site"));
  assert.ok(listed.excluded.some((target) => target.kind === "virtual_directory" && target.siteName === "Default Web Site"));

  assert.equal((await harness.service.listIisPublishTargets(operator, server.id)).targets.length, 4);
  await assert.rejects(harness.service.listIisPublishTargets(reader, server.id), /No tienes permiso/);
  harness.setIisSupported(false);
  const unsupported = await harness.service.listIisPublishTargets(admin, server.id);
  assert.equal(unsupported.supported, false);
  assert.deepEqual(unsupported.targets, []);
});

test("IIS: publica en sitio, aplicación y directorio virtual creando subcarpetas y verificando raíz permitida", async () => {
  const harness = createHarness();

  const sitePage = await harness.service.createIisWebPage(admin, server.id, {
    siteName: "Default Web Site",
    targetPath: "/",
    subfolder: "sitios/nuevo",
    fileName: "pagina.html",
    html,
  });
  assert.equal(sitePage.kind, "site");
  assert.equal(sitePage.siteName, "Default Web Site");
  assert.equal(sitePage.targetPath, "/");
  assert.equal(sitePage.siteState, "started");
  assert.equal(sitePage.physicalPath, "C:\\inetpub\\wwwroot");
  assert.equal(sitePage.path, "C:\\inetpub\\wwwroot\\sitios\\nuevo\\pagina.html");
  assert.equal(sitePage.bytesWritten, Buffer.byteLength(html, "utf8"));
  assert.deepEqual(harness.calls.filter((call) => call[0] === "createFolder").at(-1), [
    "createFolder",
    { root: "C:\\inetpub", path: "C:\\inetpub\\wwwroot\\sitios\\nuevo" },
  ]);
  assert.deepEqual(harness.calls.filter((call) => call[0] === "writeTextFile").at(-1), [
    "writeTextFile",
    { root: "C:\\inetpub", path: "C:\\inetpub\\wwwroot\\sitios\\nuevo\\pagina.html", content: html, overwrite: true },
  ]);

  const appPage = await harness.service.createIisWebPage(admin, server.id, {
    siteName: "Default Web Site",
    targetPath: "/app",
    fileName: "index.html",
    html,
    overwrite: false,
  });
  assert.equal(appPage.kind, "application");
  assert.equal(appPage.applicationPool, "DefaultAppPool");
  assert.equal(appPage.path, "C:\\inetpub\\app\\index.html");
  const appWrite = harness.calls.filter((call) => call[0] === "writeTextFile").at(-1)[1];
  assert.equal(appWrite.overwrite, false);

  const vdirPage = await harness.service.createIisWebPage(admin, server.id, {
    siteName: "Default Web Site",
    targetPath: "/app/files",
    subfolder: "docs",
    html,
  });
  assert.equal(vdirPage.kind, "virtual_directory");
  assert.equal(vdirPage.path, "C:\\inetpub\\app\\files\\docs\\index.html");

  const stoppedPage = await harness.service.createIisWebPage(admin, server.id, {
    siteName: "Stopped Site",
    html,
  });
  assert.equal(stoppedPage.siteState, "stopped");

  await assert.rejects(harness.service.createIisWebPage(operator, server.id, { siteName: "Default Web Site", html }), /No tienes permiso/);
  await assert.rejects(harness.service.createIisWebPage(admin, server.id, { siteName: "No Existe", html }), /Sitio IIS no encontrado/);
  await assert.rejects(harness.service.createIisWebPage(admin, server.id, { siteName: "Default Web Site", targetPath: "/no-existe", html }), /Aplicación o directorio virtual IIS no encontrado/);
  await assert.rejects(harness.service.createIisWebPage(admin, server.id, { siteName: "External Site", html }), /raíces permitidas/);
  await assert.rejects(harness.service.createIisWebPage(admin, server.id, { siteName: "Default Web Site", targetPath: "/app", subfolder: "../x", html }), /subcarpeta no es válida/);
  await assert.rejects(harness.service.createIisWebPage(admin, server.id, { siteName: "Default Web Site", targetPath: "/app", fileName: "script.js", html }), /\.html o \.htm/);
  await assert.rejects(harness.service.createIisWebPage(admin, server.id, { siteName: "Default Web Site", targetPath: "/app", html: "<h1>incompleto</h1>" }), /documento HTML completo/);

  assert.ok(harness.audits.some((event) => event.eventType === "server.files.operation" && event.details.operation === "files.web_page_iis" && event.details.siteName === "Default Web Site"));
  assert.ok(harness.audits.some((event) => event.eventType === "server.inventory.operation" && event.details.operation === "iis.publish_target"));
  assert.doesNotMatch(JSON.stringify(harness.audits), /sitio IIS/);

  harness.setIisSupported(false);
  await assert.rejects(harness.service.createIisWebPage(admin, server.id, { siteName: "Default Web Site", html }), /IIS no está instalado/);
});

test("WinRM: inventario IIS normaliza directorios virtuales", async () => {
  const connector = new WinRmConnector(async (_server, _credentials, mode) => {
    if (mode !== "iisInventory") return null;
    return {
      supported: true,
      sites: [{ name: "Default Web Site", state: "Started", physicalPath: "C:\\inetpub\\wwwroot", logDirectory: null, bindings: [] }],
      appPools: [{ name: "DefaultAppPool", state: "Started", managedRuntimeVersion: "v4.0" }],
      applications: [{ siteName: "Default Web Site", path: "/app", applicationPool: "DefaultAppPool", physicalPath: "C:\\inetpub\\app", enabledProtocols: "http" }],
      virtualDirectories: [{ siteName: "Default Web Site", path: "/app/files", physicalPath: "C:\\inetpub\\app\\files", applicationPool: "DefaultAppPool" }],
    };
  });
  const inventory = await connector.getIisInventory({ host: "windows.iis.test", port: 5986 }, { username: "fixture", password: "fixture" });
  assert.deepEqual(inventory.virtualDirectories, [{
    siteName: "Default Web Site",
    path: "/app/files",
    physicalPath: "C:\\inetpub\\app\\files",
    applicationPool: "DefaultAppPool",
  }]);
});

test("WinRM: inventario IIS expande variables de entorno en rutas f?sicas y logs", async () => {
  const { buildWinRmScript, WINRM_SCRIPT_MODE_CONTRACT } = await import("../dist/connectors/winrm-script.js");
  const { winRmModes } = await import("../dist/connectors/winrm-connector.js");
  const script = buildWinRmScript();
  assert.match(script, /\[Environment\]::ExpandEnvironmentVariables\(\[string\]\$site\.PhysicalPath\)/);
  assert.match(script, /\[Environment\]::ExpandEnvironmentVariables\(\[string\]\$site\.logFile\.directory\)/);
  assert.match(script, /\[Environment\]::ExpandEnvironmentVariables\(\[string\]\$_\.PhysicalPath\)/);
  assert.ok(WINRM_SCRIPT_MODE_CONTRACT.fragments.length >= 6);
  const branchModes = new Set();
  for (const fragment of WINRM_SCRIPT_MODE_CONTRACT.fragments) {
    for (const match of fragment.matchAll(/\$mode -eq '([^']+)'/g)) branchModes.add(match[1]);
  }
  assert.deepEqual([...branchModes].sort(), [...winRmModes].sort());
});

test("WinRM: coerci?n compartida de resultados normaliza booleanos, textos y objetos", async () => {
  const { asArray, asBool, asObject, isConfirmedTrue, textOrNull } = await import("../dist/connectors/result-coercion.js");
  assert.equal(asBool(true), true);
  assert.equal(asBool("True"), true);
  assert.equal(asBool(1), true);
  assert.equal(asBool("false"), false);
  assert.equal(isConfirmedTrue([{ value: "true" }]), true);
  assert.equal(isConfirmedTrue("no"), false);
  assert.deepEqual(asArray("x"), ["x"]);
  assert.deepEqual(asArray(null), []);
  assert.deepEqual(asObject({ a: 1 }, {}), { a: 1 });
  assert.deepEqual(asObject([1], { fallback: true }), { fallback: true });
  assert.equal(textOrNull(""), null);
  assert.equal(textOrNull(42), "42");
  assert.equal(textOrNull("abcdef", 3), "abc");
});
