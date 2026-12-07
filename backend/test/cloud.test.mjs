import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { test } from "node:test";
import session from "express-session";

Object.assign(process.env, {
  NODE_ENV: "test", LOCAL_AUTH_ENABLED: "true", PUBLIC_URL: "http://localhost:5173",
  DATABASE_URL: "postgresql://localhost/infraops_fixture",
  SESSION_SECRET: randomBytes(32).toString("hex"), CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
  INFRAOPS_CLOUD_CONNECTIONS: "[]",
});
const { CloudService } = await import("../dist/services/cloud-service.js");
const { AccessError, ValidationError } = await import("../dist/services/infrastructure-service.js");
const { mapAwsInstance, AwsInventoryProvider } = await import("../dist/cloud/aws-provider.js");
const { mapAzureInstance, parseAzureResource, AzureInventoryProvider } = await import("../dist/cloud/azure-provider.js");
const { parseCloudProfiles } = await import("../dist/cloud/config.js");
const { CloudConnectionService } = await import("../dist/services/cloud-connection-service.js");
const { decryptSecret } = await import("../dist/crypto.js");

function fixture(providerName = "aws") {
  const users = ["operator", "admin", "reader"].map((role) => ({
    id: randomUUID(), email: `${role}@test.example`, displayName: role, role, provider: "local",
    allowedServerIds: null, permissionOverrides: {},
  }));
  const [requester, approver, reader] = users;
  let executions = 0;
  let reads = 0;
  let failDispatch = false;
  let state = "stopped";
  const connection = { id: "fixture", name: "Fixture", provider: providerName, scopeId: "123456789012", regions: ["us-east-1"] };
  const remote = { resourceId: "i-0123456789abcdef0", name: "fixture-vm", state, region: "us-east-1", os: "linux" };
  const instances = new Map();
  const requests = new Map();
  const provider = {
    connection,
    async discover() { reads++; return [{ ...remote, state }]; },
    async get(id, region) { reads++; assert.equal(id, remote.resourceId); assert.equal(region, remote.region); return { ...remote, state }; },
    async execute() { executions++; if (failDispatch) throw new Error("PRIVATE_CLOUD_SECRET"); },
  };
  const repository = {
    async listInstances(user) { return [...instances.values()].filter((row) => user.allowedServerIds === null || user.allowedServerIds.includes(row.id)); },
    async getInstance(id) { return instances.get(id) ?? null; },
    async importInstance(conn, instance) {
      const previous = [...instances.values()].find((row) => row.resourceId === instance.resourceId);
      const row = { ...instance, id: previous?.id ?? randomUUID(), connectionId: conn.id, provider: conn.provider, scopeId: conn.scopeId, syncedAt: new Date().toISOString() };
      instances.set(row.id, row); return row;
    },
    async refreshInstance(id, instance) { const row = { ...instances.get(id), ...instance, syncedAt: new Date().toISOString() }; instances.set(id, row); return row; },
    async createRequest(instanceId, action, actor) {
      if ([...requests.values()].some((row) => row.instanceId === instanceId && ["pending", "executing", "submitted", "unknown"].includes(row.status))) throw new ValidationError("Solicitud activa");
      const row = { id: randomUUID(), instanceId, instanceName: remote.name, provider: providerName, action, requestedBy: actor.id,
        requestedByName: actor.displayName, approvedBy: null, status: "pending", createdAt: new Date().toISOString(), approvedAt: null, finishedAt: null, result: null };
      requests.set(row.id, row); return { ...row };
    },
    async getRequest(id) { const row = requests.get(id); return row ? { ...row } : null; },
    async listRequests(user) { return [...requests.values()].filter((row) => user.allowedServerIds === null || user.allowedServerIds.includes(row.instanceId)); },
    async claimRequest(id, actor, decision) {
      const row = requests.get(id);
      if (!row || row.status !== "pending" || actor.id === row.requestedBy) return null;
      Object.assign(row, { status: decision, approvedBy: actor.id, approvedAt: new Date().toISOString() });
      return { ...row };
    },
    async finishRequest(id, actor, expected, status, result) {
      const row = requests.get(id);
      if (!row || !expected.includes(row.status)) return null;
      Object.assign(row, { status, result }); return { ...row };
    },
  };
  const identities = {
    async getUserById(id) { return users.find((row) => row.id === id) ?? null; },
    async addAudit() {},
  };
  const service = new CloudService(repository, identities, new Map([[connection.id, provider]]));
  const importInstance = () => service.importInstance(approver, connection.id, remote.resourceId, remote.region);
  return { users, requester, approver, reader, repository, identities, provider, service, importInstance, requests,
    executions: () => executions, reads: () => reads, setState(value) { state = value; }, failDispatch() { failDispatch = true; } };
}

test("cloud discovery/import require global scope and lifecycle honors per-instance permissions", async () => {
  const f = fixture();
  await assert.rejects(f.service.discover(f.reader, "fixture"), AccessError);
  await assert.rejects(f.service.discover({ ...f.approver, allowedServerIds: [] }, "fixture"), AccessError);
  assert.equal(f.reads(), 0);
  const instance = await f.importInstance();
  const repeated = await f.importInstance();
  assert.equal(instance.id, repeated.id);
  assert.deepEqual(await f.service.list({ ...f.reader, allowedServerIds: [] }), []);
  await assert.rejects(f.service.refresh({ ...f.reader, allowedServerIds: [] }, instance.id), AccessError);
  await assert.rejects(f.service.request(f.reader, instance.id, "start"), AccessError);
  await assert.rejects(f.service.request({ ...f.requester, allowedServerIds: [] }, instance.id, "start"), AccessError);
});

test("connection form validates permission, encrypts credentials and survives a new service instance", async () => {
  const f = fixture();
  const stored = new Map();
  let writes = 0;
  const repository = {
    async list() { return [...stored.values()]; },
    async get(id) { return stored.get(id) ?? null; },
    async create(row) { writes++; stored.set(row.id, row); },
  };
  const connections = new CloudConnectionService(repository, new Map());
  const input = {
    name: "AWS desde formulario", provider: "aws", scopeId: "123456789012", regions: ["us-east-1"], authMode: "keys",
    accessKeyId: "FIXTURE_ACCESS", secretAccessKey: "FIXTURE_PRIVATE_SECRET", sessionToken: "FIXTURE_TEMPORARY_TOKEN",
  };
  await assert.rejects(connections.create(f.reader, input), AccessError);
  await assert.rejects(connections.create({ ...f.approver, allowedServerIds: [] }, input), AccessError);
  await assert.rejects(connections.create(f.approver, { ...input, secretAccessKey: "" }), ValidationError);
  assert.equal(writes, 0);
  const connection = await connections.create(f.approver, input);
  assert.match(connection.id, /^ui-/);
  const ciphertext = stored.get(connection.id).profileCiphertext;
  assert.doesNotMatch(ciphertext, /FIXTURE_PRIVATE_SECRET|FIXTURE_TEMPORARY_TOKEN/);
  assert.equal(JSON.parse(decryptSecret(ciphertext)).credentials.secretAccessKey, input.secretAccessKey);
  assert.doesNotMatch(JSON.stringify(connection), /accessKey|secret|token/i);
  const restored = new CloudConnectionService(repository, new Map());
  assert.deepEqual(await restored.list(), [connection]);
  assert.equal((await restored.provider(connection.id)).connection.scopeId, input.scopeId);
  assert.equal(await restored.provider("unknown"), undefined);
  const azure = await restored.create(f.approver, {
    name: "Azure formulario", provider: "azure", scopeId: randomUUID(), regions: ["eastus"], authMode: "secret",
    clientId: randomUUID(), tenantId: randomUUID(), clientSecret: "FIXTURE_AZURE_SECRET",
  });
  assert.doesNotMatch(JSON.stringify(azure), /FIXTURE_AZURE_SECRET/);
  assert.equal((await restored.provider(azure.id)).connection.provider, "azure");
});

test("cloud approval executes exactly once, rejects self-approval and requires outcome reconciliation", async () => {
  const f = fixture();
  const instance = await f.importInstance();
  const request = await f.service.request(f.requester, instance.id, "start");
  await assert.rejects(f.service.decide({ ...f.requester, role: "admin" }, request.id, true), AccessError);
  const results = await Promise.allSettled([f.service.decide(f.approver, request.id, true), f.service.decide(f.approver, request.id, true)]);
  assert.equal(results.filter((result) => result.status === "fulfilled").length, 1);
  assert.equal(f.executions(), 1);
  assert.equal((await f.repository.getRequest(request.id)).status, "submitted");
  await assert.rejects(f.service.request(f.requester, instance.id, "start"), ValidationError);
  await assert.rejects(f.service.resolve(f.approver, request.id, true, "Comprobado"), ValidationError);
  f.setState("running");
  assert.equal((await f.service.resolve(f.approver, request.id, true, "Estado running confirmado")).status, "succeeded");
});

test("revoked requester, denied approver, rejection and uncertain mutations never cause automatic retries", async () => {
  const f = fixture();
  const instance = await f.importInstance();
  const pending = await f.service.request(f.requester, instance.id, "start");
  f.requester.permissionOverrides["cloud:request"] = false;
  await assert.rejects(f.service.decide(f.approver, pending.id, true), AccessError);
  await assert.rejects(f.service.decide({ ...f.approver, allowedServerIds: [] }, pending.id, true), AccessError);
  assert.equal(f.executions(), 0);
  assert.equal((await f.service.decide(f.approver, pending.id, false)).status, "rejected");
  delete f.requester.permissionOverrides["cloud:request"];
  const request = await f.service.request(f.requester, instance.id, "start");
  f.failDispatch();
  const result = await f.service.decide(f.approver, request.id, true);
  assert.equal(result.status, "unknown");
  assert.doesNotMatch(result.result, /PRIVATE_CLOUD_SECRET/);
  await assert.rejects(f.service.decide(f.approver, request.id, true), ValidationError);
  assert.equal(f.executions(), 1);
});

test("SDK adapters page discovery, enforce IDs and submit the intended AWS/Azure operation", async () => {
  const aws = new AwsInventoryProvider({ id: "fixture", name: "Test", provider: "aws", accountId: "123456789012", regions: ["us-east-1"] });
  const commands = [];
  let page = 0;
  aws.verifyAccount = async () => {};
  aws.client = () => ({ destroy() {}, async send(command) {
    commands.push(command);
    if (command.constructor.name === "DescribeInstancesCommand") {
      page++;
      return { Reservations: [{ Instances: [{ InstanceId: `i-0123456789abcdef${page}`, Platform: "Windows", State: { Name: "stopped" } }] }], NextToken: page === 1 ? "page2" : undefined };
    }
    return {};
  } });
  assert.equal((await aws.discover()).length, 2);
  assert.equal(commands[1].input.NextToken, "page2");
  for (const action of ["start", "stop", "restart"]) await aws.execute("i-0123456789abcdef0", "us-east-1", action);
  assert.deepEqual(commands.slice(2).map((command) => command.constructor.name), ["StartInstancesCommand", "StopInstancesCommand", "RebootInstancesCommand"]);
  await assert.rejects(aws.get("invalid", "us-east-1"));
  assert.equal(mapAwsInstance({ InstanceId: "i-test", Platform: "Windows" }, "us-east-1").os, "windows");

  const subscriptionId = randomUUID();
  const resourceId = `/subscriptions/${subscriptionId}/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm`;
  const profile = { id: "az", name: "Azure", provider: "azure", subscriptionId, regions: ["eastus"], credentialMode: "cli" };
  const azure = new AzureInventoryProvider(profile);
  const calls = [];
  azure.client = () => ({ virtualMachines: {
    beginStart: async (...args) => calls.push(["start", ...args]),
    beginDeallocate: async (...args) => calls.push(["deallocate", ...args]),
    beginRestart: async (...args) => calls.push(["restart", ...args]),
  } });
  for (const action of ["start", "stop", "restart"]) await azure.execute(resourceId, "eastus", action);
  assert.deepEqual(calls.map((call) => call[0]), ["start", "deallocate", "restart"]);
  assert.throws(() => parseAzureResource(resourceId, randomUUID()));
  assert.equal(mapAzureInstance({ id: resourceId, location: "eastus", instanceView: { statuses: [{ code: "PowerState/running" }] } }).state, "running");
  assert.throws(() => parseCloudProfiles('[{"provider":"aws"}]'));
});

test("GraphQL session and MCP bearer share cloud scopes, but only GraphQL can approve", async () => {
  const { createApp } = await import("../dist/app.js");
  const f = fixture();
  const profiles = new Map();
  const connectionStore = new CloudConnectionService({
    async list() { return [...profiles.values()]; },
    async get(id) { return profiles.get(id) ?? null; },
    async create(row) { profiles.set(row.id, row); },
  }, new Map([["fixture", f.provider]]));
  f.service = new CloudService(f.repository, f.identities, new Map([["fixture", f.provider]]), connectionStore);
  const instance = await f.importInstance();
  const repository = { ...f.identities,
    async verifyLocalUser(email, password) { return password === "fixture-password" ? f.users.find((user) => user.email === email) : null; },
    async verifyApiToken() { return f.reader; },
  };
  const app = createApp({ repository, registry: {}, sessionStore: new session.MemoryStore(), cloudService: f.service });
  const server = createServer(app).listen(0, "127.0.0.1");
  await once(server, "listening");
  const url = `http://127.0.0.1:${server.address().port}`;
  try {
    const login = await fetch(url + "/api/auth/local", { method: "POST", headers: { origin: process.env.PUBLIC_URL, "content-type": "application/json" }, body: JSON.stringify({ email: f.approver.email, password: "fixture-password" }) });
    assert.equal(login.status, 200);
    const cookie = login.headers.get("set-cookie").split(";")[0];
    const send = (query, variables) => fetch(url + "/graphql", { method: "POST", headers: { origin: process.env.PUBLIC_URL, "content-type": "application/json", cookie }, body: JSON.stringify({ query, variables }) });
    const created = await send(`mutation($input: CloudConnectionInput!) { createCloudConnection(input: $input) { id name provider scopeId regions } }`, {
      input: { name: "Cuenta por formulario", provider: "aws", scopeId: "123456789012", regions: ["us-east-1"], authMode: "keys", accessKeyId: "FIXTURE", secretAccessKey: "PRIVATE_FORM_SECRET" },
    });
    const createdBody = await created.json();
    assert.equal(createdBody.data.createCloudConnection.name, "Cuenta por formulario");
    assert.doesNotMatch(JSON.stringify(createdBody), /PRIVATE_FORM_SECRET|profileCiphertext/);
    assert.equal(profiles.size, 1);
    const pending = await f.service.request(f.requester, instance.id, "start");
    const response = await send("mutation($id: ID!) { decideCloudAction(id: $id, approve: true) { status } }", { id: pending.id });
    assert.equal((await response.json()).data.decideCloudAction.status, "submitted");
    const bearerGraphql = await fetch(url + "/graphql", { method: "POST", headers: { authorization: "Bearer io_test", "content-type": "application/json" }, body: JSON.stringify({ query: "{ cloudInstances { id } }" }) });
    assert.equal(bearerGraphql.status, 401);
    const mcp = await fetch(url + "/mcp", { method: "POST", headers: { authorization: "Bearer io_test", "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }) });
    const tools = (await mcp.json()).result.tools.map((tool) => tool.name);
    assert.ok(tools.includes("cloud.request_action"));
    assert.ok(!tools.some((name) => /approve|decide|resolve/.test(name)));
  } finally { await new Promise((resolve) => server.close(resolve)); }
});
