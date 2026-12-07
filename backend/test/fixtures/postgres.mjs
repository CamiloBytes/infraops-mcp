import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const backend = join(import.meta.dirname, "../..");
const dependencies = process.argv[2];
if (!dependencies) throw Error("Indica la carpeta temporal que contiene embedded-postgres");
const { default: getBinaries } = await import(pathToFileURL(join(dependencies, "node_modules/embedded-postgres/dist/binary.js")));
const { initdb, pg_ctl: pgCtl } = await getBinaries();
const { Client } = createRequire(join(backend, "package.json"))("pg");
async function localPort() {
  const reservation = createServer().listen(0, "127.0.0.1");
  await once(reservation, "listening");
  const { port } = reservation.address();
  await new Promise((resolve) => reservation.close(resolve));
  return port;
}
const port = await localPort();
const password = randomBytes(24).toString("hex");
const temporary = mkdtempSync(join(tmpdir(), "infraops-pg-"));
const cluster = join(temporary, "data");
const passwordFile = join(temporary, "fixture-password");
function native(binary, ...args) {
  const command = spawnSync(binary, args, { encoding: "utf8", windowsHide: true, timeout: 30_000 });
  if (command.status !== 0) throw Error(command.error?.message ?? command.stderr + command.stdout);
}
const db = (name) => `postgresql://infraops_fixture:${password}@127.0.0.1:${port}/${name}`;
const migrate = (url, ...args) => {
  const cli = join(backend, "node_modules/prisma/build/index.js");
  const command = spawnSync(process.execPath, [cli, "migrate", ...args], {
    cwd: backend, env: { ...process.env, DATABASE_URL: url, CI: "true", CHECKPOINT_DISABLE: "1" },
    encoding: "utf8", windowsHide: true,
  });
  if (command.status !== 0) throw Error(command.stderr + command.stdout);
  return command.stdout;
};
const uuid = randomUUID;
const hostOne = uuid();
const hostTwo = uuid();
const people = [
  { id: uuid(), scope: null, role: "admin" },
  { id: uuid(), scope: [], role: "root" },
  { id: uuid(), scope: [hostOne], role: "admin" },
  { id: uuid(), scope: [hostOne], role: "operator" },
];
let started;
let raw;
let prisma;
try {
  writeFileSync(passwordFile, password, { mode: 0o600 });
  native(initdb, "-D", cluster, "-U", "infraops_fixture", "-A", "scram-sha-256", "--pwfile", passwordFile, "--locale=C");
  rmSync(passwordFile);
  appendFileSync(join(cluster, "postgresql.conf"), `\nlisten_addresses = '127.0.0.1'\nport = ${port}\n`);
  native(pgCtl, "start", "-D", cluster, "-l", join(temporary, "server.log"), "-w", "-t", "15");
  started = true;
  const bootstrap = new Client({ connectionString: db("postgres") });
  await bootstrap.connect();
  try {
    await bootstrap.query("CREATE DATABASE legacy_fixture");
    await bootstrap.query("CREATE DATABASE clean_fixture");
  } finally {
    await bootstrap.end();
  }
  const clean = db("clean_fixture");
  const fresh = migrate(clean, "deploy");
  assert.match(fresh, /20261129000000_init/);
  assert.match(fresh, /20261129010000_explicit_server_scope/);
  assert.match(migrate(clean, "status"), /up to date/);
  console.log("OK: prisma migrate deploy desde base vacía y ambas migraciones registradas");

  const legacy = db("legacy_fixture");
  raw = new Client({ connectionString: legacy });
  await raw.connect();
  const engine = await raw.query("select current_setting('server_version') as version");
  console.log("Motor PostgreSQL", engine.rows[0].version);
  await raw.query(readFileSync(join(backend, "prisma/migrations/20261129000000_init/migration.sql"), "utf8"));
  const oldServer = uuid();
  await raw.query("INSERT INTO servers (id, name, host, os, connector, port, credential_ciphertext) VALUES ($1, 'Anterior', 'anterior.example.test', 'linux', 'ssh', 22, 'fixture')", [oldServer]);
  for (const { id, scope, role } of people) {
    await raw.query('insert into users (id, provider, subject, email, display_name, role, allowed_server_ids) values ($1, \'local\', $2, $3, $2, $4, $5)',
      [id, id, id + "@example.test", role, scope]);
  }
  migrate(legacy, "resolve", "--applied", "20261129000000_init");
  assert.match(migrate(legacy, "deploy"), /20261129010000_explicit_server_scope/);
  assert.match(migrate(legacy, "deploy"), /No pending migrations/);
  assert.equal((await raw.query("SELECT location FROM servers WHERE id = $1", [oldServer])).rows[0].location, "on_premise");
  const scopes = await raw.query("select id, allowed_server_ids, all_servers_allowed from users");
  for (const { id, scope } of people) {
    assert.deepEqual(scopes.rows.find((row) => row.id === id), { id, allowed_server_ids: scope ?? [], all_servers_allowed: scope === null });
  }
  console.log("OK: migración sobre datos anteriores conserva NULL, lista vacía y alcance parcial");

  Object.assign(process.env, {
    DATABASE_URL: legacy, SESSION_SECRET: randomBytes(32).toString("base64"),
    CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
    NODE_ENV: "test", LOCAL_AUTH_ENABLED: "true", LOCAL_TEST_PASSWORD: randomBytes(32).toString("base64"),
  });
  ({ prisma } = await import("../../dist/models/prisma.js"));
  const { infrastructureRepository: repository } = await import("../../dist/models/prisma-infrastructure-repository.js");
  const { seedLocalTestUsers } = await import("../../dist/seed.js");
  const { InfrastructureService, MissingEntityError } = await import("../../dist/services/infrastructure-service.js");
  const { config } = await import("../../dist/config.js");
  const { encryptSecret } = await import("../../dist/crypto.js");
  const credentialCiphertext = encryptSecret(JSON.stringify({ username: "fixture" }));
  for (const [id, name] of [[hostOne, "uno"], [hostTwo, "dos"]]) {
    await prisma.server.create({ data: { id, name, host: name + ".example.test", os: "linux", connector: "ssh", port: 22, credentialCiphertext } });
  }
  const [all, none, restricted, requester] = await Promise.all(people.map((person) => repository.getUserById(person.id)));
  assert.deepEqual([all.allowedServerIds, none.allowedServerIds, restricted.allowedServerIds], [null, [], [hostOne]]);
  assert.deepEqual((await repository.listServers(all)).map(({ id }) => id).sort(), [hostOne, hostTwo, oldServer].sort());
  assert.deepEqual(await repository.listServers(none), []);
  assert.deepEqual((await repository.listServers(restricted)).map(({ id }) => id), [hostOne]);
  assert.deepEqual((await repository.updateUserPolicy(none.id, "root", null, {})).allowedServerIds, null);
  assert.deepEqual((await repository.updateUserPolicy(none.id, "root", [], {})).allowedServerIds, []);
  console.log("OK: lectura, escritura y filtro de alcance con el repositorio Prisma");
  const directInventory = new InfrastructureService(repository, {});
  const directInput = { name: "Directo", host: "directo.example.test", os: "linux", connector: "ssh", port: 22,
    credentials: { username: "fixture", password: randomUUID(), hostFingerprint: "SHA256:fixture" } };
  await assert.rejects(directInventory.registerServer(restricted, { ...directInput, location: "aws" }), /alcance general/);
  const direct = await directInventory.registerServer(all, { ...directInput, location: "aws" });
  assert.equal((await repository.getServer(direct.id)).location, "aws");
  assert.equal((await directInventory.updateServer(all, direct.id, directInput)).location, "aws");
  assert.equal((await directInventory.updateServer(all, direct.id, { ...directInput, location: "azure" })).location, "azure");
  assert.equal((await repository.getServer(direct.id)).location, "azure");
  assert.equal((await directInventory.registerServer(all, directInput)).location, "on_premise");
  console.log("OK: ubicación persiste, respeta permisos y mantiene el valor al editar sin enviarlo");

  const seedCommand = spawnSync(process.execPath, [join(backend, "node_modules/prisma/build/index.js"), "db", "seed", "--", "--create-only"], {
    cwd: backend, env: { ...process.env, CI: "true", CHECKPOINT_DISABLE: "1" }, encoding: "utf8", windowsHide: true,
  });
  assert.equal(seedCommand.status, 0, seedCommand.stderr || seedCommand.stdout);
  for (const role of ["root", "admin", "operator", "reader"]) {
    const user = await repository.verifyLocalUser(role + "@infraops.test", process.env.LOCAL_TEST_PASSWORD);
    assert.equal(user?.role, role);
    assert.equal(user?.allowedServerIds, null);
  }
  const operator = await repository.verifyLocalUser("operator@infraops.test", process.env.LOCAL_TEST_PASSWORD);
  await repository.updateUserPolicy(operator.id, "reader", [hostOne], { "servers:read": false });
  await prisma.user.update({ where: { id: operator.id }, data: { displayName: "Perfil personalizado" } });
  const previousPassword = config.localTestPassword;
  config.localTestPassword = randomBytes(24).toString("base64");
  await seedLocalTestUsers(true);
  assert.equal(await repository.verifyLocalUser(operator.email, config.localTestPassword), null);
  assert.equal((await repository.verifyLocalUser(operator.email, previousPassword)).id, operator.id);
  await seedLocalTestUsers();
  assert.equal(await repository.verifyLocalUser(operator.email, previousPassword), null);
  const rotated = await repository.verifyLocalUser(operator.email, config.localTestPassword);
  assert.deepEqual(
    { role: rotated.role, name: rotated.displayName, scope: rotated.allowedServerIds, overrides: rotated.permissionOverrides },
    { role: "reader", name: "Perfil personalizado", scope: [hostOne], overrides: { "servers:read": false } },
  );
  console.log("OK: Prisma CLI crea perfiles ausentes y la rotación conserva las políticas y el nombre");

  const panelPort = await localPort();
  const panelUrl = `http://127.0.0.1:${panelPort}`;
  const panel = spawn(process.execPath, [join(backend, "dist/index.js")], {
    env: {
      ...process.env, PORT: String(panelPort), PUBLIC_URL: panelUrl, BIND_HOST: "127.0.0.1",
      LOCAL_TEST_PASSWORD: randomBytes(24).toString("base64"),
    },
    windowsHide: true,
    stdio: "ignore",
  });
  const panelExit = once(panel, "exit");
  try {
    const deadline = Date.now() + 8_000;
    let healthy;
    while (Date.now() < deadline && panel.exitCode === null) {
      healthy = await fetch(panelUrl + "/healthz", { signal: AbortSignal.timeout(500) }).catch(() => undefined);
      if (healthy?.ok) break;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    assert.equal(healthy?.status, 200);
    assert.equal((await fetch(panelUrl + "/")).status, 200);
    const login = await fetch(panelUrl + "/api/auth/local", {
      method: "POST",
      headers: { "content-type": "application/json", origin: panelUrl },
      body: JSON.stringify({ email: operator.email, password: config.localTestPassword }),
    });
    assert.equal(login.status, 200);
    assert.equal((await login.json()).user.role, "reader");
  } finally {
    panel.kill();
    await panelExit;
  }
  console.log("OK: backend compilado arranca contra PostgreSQL, responde y conserva el acceso tras reinicio");

  const oidc = await prisma.user.create({ data: { subject: "oidc-fixture", provider: "oidc", displayName: "OIDC", email: "oidc@example.test" } });
  const [localHash, oidcHash] = [randomBytes(32).toString("hex"), randomBytes(32).toString("hex")];
  await repository.createApiToken(all.id, localHash, "local-fixture");
  await repository.createApiToken(oidc.id, oidcHash, "oidc-fixture");
  config.env = "production";
  try {
    assert.equal(await repository.verifyApiToken(localHash), null);
    assert.equal((await repository.verifyApiToken(oidcHash)).id, oidc.id);
  } finally {
    config.env = "test";
  }
  console.log("OK: cuatro perfiles locales y filtro de tokens en producción con persistencia real");

  let executions = 0;
  const connector = { async changeService() {
    executions += 1;
    await new Promise((resolve) => setTimeout(resolve, 50));
    return "ejecución simulada";
  } };
  const infrastructure = new InfrastructureService(repository, { ssh: connector, winrm: connector });
  const outOfScope = await infrastructure.requestServiceAction({ ...requester, allowedServerIds: null }, hostTwo, "fixture.service", "restart");
  await assert.rejects(infrastructure.approveAction(restricted, outOfScope.id), MissingEntityError);
  assert.equal(executions, 0);
  for (let iteration = 0; iteration < 5; iteration++) {
    const action = await infrastructure.requestServiceAction(requester, hostOne, "fixture.service", "restart");
    const outcomes = await Promise.allSettled([infrastructure.approveAction(all, action.id), infrastructure.approveAction(restricted, action.id)]);
    assert.equal(outcomes.filter(({ status }) => status === "fulfilled").length, 1);
    assert.ok(outcomes.find(({ status }) => status === "rejected").reason instanceof MissingEntityError);
    assert.equal((await repository.getAction(action.id, all)).status, "succeeded");
    assert.equal(executions, iteration + 1);
  }
  console.log("OK: cinco carreras de aprobación y una sola ejecución simulada por solicitud");

  const { PrismaCloudRepository } = await import("../../dist/models/prisma-cloud-repository.js");
  const { CloudService } = await import("../../dist/services/cloud-service.js");
  const cloudRepository = new PrismaCloudRepository();
  const cloudConnection = { id: "pg-fixture", name: "AWS fixture", provider: "aws", scopeId: "123456789012", regions: ["us-east-1"] };
  let cloudState = "stopped";
  let cloudExecutions = 0;
  const cloudRemote = { resourceId: "i-0123456789abcdef0", region: "us-east-1", state: cloudState, name: "Fixture VM", os: "linux" };
  const cloudProvider = {
    connection: cloudConnection,
    async get() { return { ...cloudRemote, state: cloudState }; },
    async discover() { return [{ ...cloudRemote, state: cloudState }]; },
    async execute() { cloudExecutions++; },
  };
  const cloudService = new CloudService(cloudRepository, repository, new Map([[cloudConnection.id, cloudProvider]]));
  const cloudInstance = await cloudService.importInstance(all, cloudConnection.id, cloudRemote.resourceId, cloudRemote.region);
  const imports = await Promise.all([
    cloudService.importInstance(all, cloudConnection.id, cloudRemote.resourceId, cloudRemote.region),
    cloudService.importInstance(all, cloudConnection.id, cloudRemote.resourceId, cloudRemote.region),
  ]);
  assert.ok(imports.every((instance) => instance.id === cloudInstance.id));
  const cloudRequester = await repository.updateUserPolicy(requester.id, "operator", [cloudInstance.id], {});
  const scopedApprover = await repository.updateUserPolicy(restricted.id, "admin", [cloudInstance.id], {});
  assert.equal((await cloudService.list(scopedApprover)).length, 1);
  assert.deepEqual(await cloudService.list({ ...scopedApprover, allowedServerIds: [] }), []);
  const requests = await Promise.allSettled([
    cloudService.request(cloudRequester, cloudInstance.id, "start"),
    cloudService.request(cloudRequester, cloudInstance.id, "start"),
  ]);
  assert.equal(requests.filter((result) => result.status === "fulfilled").length, 1);
  const request = requests.find((result) => result.status === "fulfilled").value;
  const decisions = await Promise.allSettled([
    cloudService.decide(all, request.id, true),
    cloudService.decide(scopedApprover, request.id, true),
  ]);
  assert.equal(decisions.filter((result) => result.status === "fulfilled").length, 1);
  assert.equal(cloudExecutions, 1);
  assert.equal((await cloudRepository.getRequest(request.id)).status, "submitted");
  await assert.rejects(cloudService.request(cloudRequester, cloudInstance.id, "start"));
  cloudState = "running";
  await cloudService.resolve(all, request.id, true, "Proveedor confirmó running en fixture");
  assert.equal((await cloudRepository.getRequest(request.id)).status, "succeeded");
  await cloudService.request(cloudRequester, cloudInstance.id, "stop");
  const cloudAudit = await prisma.auditEvent.count({ where: { eventType: { startsWith: "cloud." } } });
  assert.ok(cloudAudit >= 6);
  console.log("OK: migración cloud, importación concurrente idempotente, scopes y exclusión de solicitudes/aprobaciones duplicadas con Prisma real");

  const { PrismaCloudConnectionRepository } = await import("../../dist/models/prisma-cloud-connection-repository.js");
  const { CloudConnectionService } = await import("../../dist/services/cloud-connection-service.js");
  const profileRepository = new PrismaCloudConnectionRepository();
  const profileService = new CloudConnectionService(profileRepository, new Map());
  const connection = await profileService.create(all, {
    name: "Conexión de formulario", provider: "aws", scopeId: "123456789012", regions: ["us-east-1"], authMode: "keys",
    accessKeyId: "FIXTURE_ACCESS_KEY", secretAccessKey: "FIXTURE_SECRET_KEY",
  });
  const persisted = await profileRepository.get(connection.id);
  assert.ok(persisted);
  assert.doesNotMatch(persisted.profileCiphertext, /FIXTURE_SECRET_KEY/);
  const reloadedProfiles = new CloudConnectionService(profileRepository, new Map());
  assert.equal((await reloadedProfiles.list())[0].id, connection.id);
  assert.equal((await reloadedProfiles.provider(connection.id)).connection.scopeId, "123456789012");
  assert.equal(await prisma.auditEvent.count({ where: { eventType: "cloud.connection.created", targetId: connection.id } }), 1);
  console.log("OK: formulario cloud persiste credenciales cifradas y auditoría con Prisma, sin reiniciar el backend");
} finally {
  if (prisma) await prisma.$disconnect();
  if (raw) await raw.end();
  if (started) native(pgCtl, "stop", "-D", cluster, "-m", "fast", "-w", "-t", "15");
  rmSync(temporary, { recursive: true, force: true, maxRetries: 4 });
}
