import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { createHash, randomBytes, randomUUID, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, request } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { promisify } from "node:util";
import session from "express-session";
import { safeReturnPath, hasPermission } from "@infraops/contracts";

const origin = "http://localhost:5173";
Object.assign(process.env, {
  NODE_ENV: "test",
  LOCAL_AUTH_ENABLED: "true",
  PUBLIC_URL: origin,
  DATABASE_URL: "postgresql://localhost:5432/infraops_test",
  SESSION_SECRET: randomBytes(32).toString("hex"),
  CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
});

const { createApp } = await import("../dist/app.js");
const { encryptSecret } = await import("../dist/crypto.js");
const { config } = await import("../dist/config.js");

const hostId = randomUUID();
const actionId = randomUUID();
const token = `io_${randomBytes(32).toString("base64url")}`;
const tokenHash = createHash("sha256").update(token).digest("hex");
const password = randomBytes(32).toString("base64url");
const denied = { id: randomUUID(), email: "scoped@example.test", displayName: "Scoped", provider: "local", role: "reader", allowedServerIds: [], permissionOverrides: {} };
const reader = { ...denied, id: randomUUID(), email: "reader@example.test", allowedServerIds: [hostId] };
const admin = { ...reader, id: randomUUID(), email: "admin@example.test", role: "admin" };
const users = [denied, reader, admin];
const remote = { id: hostId, connector: "ssh", host: "fixture.example.test", credentialCiphertext: encryptSecret(JSON.stringify({ username: "fixture" })) };
let probes = 0;
let fileCalls = 0;
let tokenVerifications = 0;
let audit = [];
const connector = {
  capabilities: ["admin"],
  async checkConnection(server, credentials) {
    assert.equal(server, remote);
    assert.equal(credentials.username, "fixture");
    probes += 1;
    if (probes > 1) throw new Error("detalle privado del conector");
  },
  async listFiles() {
    fileCalls += 1;
    return [{ fileName: "index.html", size: 12, modifiedAt: new Date(0).toISOString() }];
  },
  async downloadFile() {
    fileCalls += 1;
    return Buffer.from("<html></html>");
  },
};
const repository = {
  async getUserById(id) { return users.find((user) => user.id === id) ?? null; },
  async verifyLocalUser(email, supplied) {
    return supplied === password ? users.find((user) => user.email === email) : null;
  },
  async verifyApiToken(hash) {
    tokenVerifications += 1;
    return hash === tokenHash ? reader : null;
  },
  async getServer(id) { return id === hostId ? remote : null; },
  async getAction() { return { id: actionId, status: "pending", serverId: hostId, requestedBy: admin.id }; },
  async decideAction() { assert.fail("La aprobación propia no debe alcanzar el repositorio de escritura"); },
  async addAudit(_actor, event, _type, _id, details) { audit.push({ event, details }); },
};

let server;
let temporary;
let certificate;
let simulatedSessionStatus;
let showTestSso = false;
before(async () => {
  temporary = mkdtempSync(join(tmpdir(), "infraops-test-"));
  const certPath = join(temporary, "cert.pem");
  const keyPath = join(temporary, "key.pem");
  execFileSync(process.env.OPENSSL_BIN ?? "openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", keyPath, "-out", certPath,
    "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
  ], { stdio: "ignore", windowsHide: true });
  certificate = readFileSync(certPath);
  const app = createApp({ repository, registry: { ssh: connector, winrm: connector }, sessionStore: new session.MemoryStore() });
  server = createServer({ key: readFileSync(keyPath), cert: certificate }, (request, response) => {
    if (showTestSso && request.url === "/api/auth/providers") {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ sso: true, local: true }));
      return;
    }
    if (simulatedSessionStatus && request.url === "/api/auth/me") {
      response.writeHead(simulatedSessionStatus, { "content-type": "application/json" });
      response.end(JSON.stringify({ error: "Respuesta de la prueba de sesión" }));
      return;
    }
    app(request, response);
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
});

after(async () => {
  if (server) await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  if (temporary) rmSync(temporary, { recursive: true, force: true, maxRetries: 4 });
});

function send(path, { method = "GET", headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const connection = request({
      host: "127.0.0.1", servername: "localhost", port: server.address().port,
      path, method, headers: { "content-type": "application/json", accept: "text/html, application/json", ...headers }, ca: certificate,
    }, (response) => {
      let text = "";
      response.setEncoding("utf8");
      response.on("data", (chunk) => { text += chunk; });
      response.on("end", () => resolve({ status: response.statusCode, headers: response.headers, text, json: () => JSON.parse(text) }));
      response.on("error", reject);
    });
    connection.on("error", reject);
    connection.end(body ? JSON.stringify(body) : undefined);
  });
}

async function login(user) {
  const result = await send("/api/auth/local", { method: "POST", headers: { origin }, body: { email: user.email, password } });
  assert.equal(result.status, 200);
  assert.match(result.headers["set-cookie"][0], /HttpOnly; SameSite=Lax/);
  assert.doesNotMatch(result.headers["set-cookie"][0], /; Secure(?:;|$)/);
  return result.headers["set-cookie"][0].split(";")[0];
}

function graphql(query, cookie, headers = {}) {
  return send("/graphql", { method: "POST", headers: { origin, ...(cookie ? { cookie } : {}), ...headers }, body: { query } });
}

function mcp(body) {
  return send("/mcp", {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, accept: "application/json, text/event-stream" },
    body,
  });
}

test("el panel local admite origen HTTP, cookies no Secure y conserva rutas reservadas", async () => {
  for (const path of ["/", "/login", "/servidores", `/servidores/${hostId}`, "/aprobaciones", "/usuarios", "/auditoria", "/acceso-mcp"]) {
    const result = await send(path);
    assert.equal(result.status, 200, path);
    assert.match(result.text, /id="root"/, path);
    assert.equal(result.headers["cache-control"], "no-store");
    assert.equal(result.headers["strict-transport-security"], undefined);
  }
  for (const path of ["/api/inexistente", "/auth/inexistente", "/assets/missing.js", "/servidores/missing.css"]) {
    const result = await send(path);
    assert.equal(result.status, 404, path);
    assert.match(result.headers["content-type"], /application\/json/);
  }
  assert.equal((await send("/healthz")).json().status, "ok");
});

test("la política separa falta de sesión, origen denegado y token MCP", async () => {
  assert.equal((await send("/api/auth/me")).status, 401);
  assert.equal((await graphql("query { me { id } }")).status, 401);
  assert.equal((await graphql("query { me { id } }", undefined, { origin: "https://example.test" })).status, 403);
  assert.equal((await graphql("query { me { id } }", undefined, { authorization: `Bearer ${token}` })).status, 401);
  assert.equal(tokenVerifications, 0);
  const cookie = await login(reader);
  assert.equal((await send("/api/auth/me", { headers: { cookie } })).json().user.id, reader.id);
  assert.equal((await send("/mcp", { headers: { cookie } })).status, 401);
  const initialized = await send("/mcp", {
    method: "POST", headers: { authorization: `Bearer ${token}`, accept: "application/json, text/event-stream" },
    body: { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "fixture", version: "1" } } },
  });
  assert.equal(initialized.status, 200);
  assert.equal(initialized.json().result.serverInfo.name, "infraops-mcp");
});

test("MCP expone herramientas acotadas de archivos y aplica permisos antes de conectar", async () => {
  const tools = await mcp({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.equal(tools.status, 200);
  const names = tools.json().result.tools.map((tool) => tool.name);
  for (const name of ["servers.list_files", "servers.download_file", "servers.write_file", "servers.deploy", "servers.run_command"]) {
    assert.ok(names.includes(name), `Falta herramienta ${name}`);
  }

  const listed = await mcp({
    jsonrpc: "2.0", id: 3, method: "tools/call",
    params: { name: "servers.list_files", arguments: { serverId: hostId } },
  });
  assert.equal(listed.status, 200);
  assert.deepEqual(JSON.parse(listed.json().result.content[0].text)[0].fileName, "index.html");

  const deniedWrite = await mcp({
    jsonrpc: "2.0", id: 4, method: "tools/call",
    params: { name: "servers.write_file", arguments: { serverId: hostId, fileName: "index.html", content: "<!doctype html>" } },
  });
  assert.equal(deniedWrite.json().result.isError, true);
  assert.equal(fileCalls, 1);
});

test("la prueba de conexión exige permisos y alcance, y sanitiza el fallo remoto", async () => {
  const query = `query { checkServerConnection(serverId: "${hostId}") { connected message } }`;
  const blocked = await graphql(query, await login(denied));
  assert.equal(blocked.json().errors[0].extensions.code, "FORBIDDEN");
  assert.equal(probes, 0);
  const cookie = await login(reader);
  const success = await graphql(query, cookie);
  assert.equal(success.json().data.checkServerConnection.connected, true);
  const failure = await graphql(query, cookie);
  assert.equal(failure.json().data.checkServerConnection.connected, false);
  assert.doesNotMatch(failure.text, /detalle privado|credentialCiphertext/);
  assert.deepEqual(audit.filter(({ event }) => event === "server.connection.checked").map(({ details }) => details.connected), [true, false]);
  const invalid = await graphql('query { checkServerConnection(serverId: "bad-id") { connected } }', cookie);
  assert.equal(invalid.json().errors[0].extensions.code, "BAD_USER_INPUT");
});

test("una persona no puede aprobar su propia solicitud", async () => {
  const result = await graphql(`mutation { approveAction(id: "${actionId}") { id } }`, await login(admin));
  assert.equal(result.json().errors[0].extensions.code, "FORBIDDEN");
});

test("en producción se invalidan las sesiones y tokens locales ya emitidos", async () => {
  const cookie = await login(reader);
  config.env = "production";
  try {
    assert.equal((await send("/api/auth/me", { headers: { cookie } })).status, 401);
    assert.equal((await send("/api/auth/providers")).json().local, false);
    assert.equal((await send("/mcp", { headers: { authorization: `Bearer ${token}` } })).status, 401);
  } finally {
    config.env = "test";
  }
});

test("el retorno de inicio de sesión acepta las rutas internas previstas", () => {
  assert.equal(safeReturnPath(`/servidores/${hostId}?tab=salud#inicio`), `/servidores/${hostId}?tab=salud#inicio`);
  for (const value of ["//evil.test", "/\\evil.test", "/ignored/..//evil.test", "/ignored/../..//", "https://evil.test", "/auth/oidc", "/assets/a.js", "/login"]) {
    assert.equal(safeReturnPath(value), "/", value);
  }
  assert.equal(hasPermission("reader", { "servers:read": false }, "services:read"), false);
  assert.equal(hasPermission("reader", { "servers:connect": false }, "servers:connect"), false);
});

test("OpenCode conecta al endpoint MCP HTTPS con bearer y certificado explícito", {
  skip: !process.env.OPENCODE_BIN,
  timeout: 25_000,
}, async () => {
  const before = tokenVerifications;
  const workspace = join(import.meta.dirname, "../..");
  const { stdout } = await promisify(execFile)(process.env.OPENCODE_BIN, ["--pure", "mcp", "list"], {
    cwd: workspace, windowsHide: true, timeout: 18_000,
    env: {
      ...process.env,
      XDG_CONFIG_HOME: join(temporary, "opencode-config"),
      XDG_DATA_HOME: join(temporary, "opencode-data"),
      XDG_CACHE_HOME: join(temporary, "opencode-cache"),
      XDG_STATE_HOME: join(temporary, "opencode-state"),
      OPENCODE_DISABLE_AUTOUPDATE: "1",
      OPENCODE_CONFIG: join(workspace, "opencode.json"),
      INFRAOPS_MCP_URL: `https://localhost:${server.address().port}/mcp`,
      INFRAOPS_MCP_TOKEN: token,
      NODE_EXTRA_CA_CERTS: join(temporary, "cert.pem"),
    },
  });
  assert.match(stdout, /infraops/i);
  assert.ok(tokenVerifications > before, "El servidor no recibió el bearer de OpenCode");
  assert.doesNotMatch(stdout, new RegExp(token));
  assert.match(stdout, /connected/i);
});

test("el navegador conserva el destino y distingue 401, 403 y caída de la API", {
  skip: !process.env.BROWSER_BIN,
  timeout: 30_000,
}, async () => {
  const publicKey = new X509Certificate(certificate).publicKey.export({ type: "spki", format: "der" });
  const fingerprint = createHash("sha256").update(publicKey).digest("base64");
  const url = `https://localhost:${server.address().port}/servidores/${hostId}`;
  const run = promisify(execFile);
  async function render() {
    const { stdout } = await run(process.env.BROWSER_BIN, [
      "--headless", "--no-first-run", "--disable-gpu", "--disable-extensions", "--disable-background-networking",
      `--user-data-dir=${join(temporary, randomUUID())}`,
      `--ignore-certificate-errors-spki-list=${fingerprint}`,
      "--virtual-time-budget=5000", "--dump-dom", url,
    ], { windowsHide: true, timeout: 8_000 });
    return stdout;
  }
  try {
    showTestSso = true;
    const login = await render();
    assert.match(login, /Inicia sesión/);
    assert.ok(login.includes(`returnTo=%2Fservidores%2F${hostId}`));
    simulatedSessionStatus = 403;
    assert.match(await render(), /Acceso denegado/);
    simulatedSessionStatus = 503;
    const unavailable = await render();
    assert.match(unavailable, /InfraOps no está disponible/);
    assert.match(unavailable, /Reintentar/);
  } finally {
    showTestSso = false;
    simulatedSessionStatus = undefined;
  }
});
