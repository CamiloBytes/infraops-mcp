import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { z } from "zod";
import { allPermissions } from "@infraops/contracts";

const { capabilities, defineCapability, getCapability } = await import("../dist/capabilities/index.js");
const { auditExportQuerySchema, operationRequestSchema, operationWindowInputSchema } = await import("../dist/validation/inputs.js");

const expectedNames = [
  "cloud.instances", "cloud.refresh", "cloud.request_action", "cloud.actions",
  "servers.list", "servers.health", "services.list",
  "servers.list_files", "servers.download_file", "servers.web_roots", "servers.create_web_page", "servers.create_iis_web_page", "servers.write_file", "servers.deploy", "servers.run_command",
  "services.request_action", "actions.list",
  "servers.system_info", "servers.listening_ports", "servers.find_port", "servers.list_processes",
  "servers.disk_usage", "servers.tail_log", "servers.search_logs", "servers.log_sources",
  "servers.list_system_users", "servers.network_info", "servers.network_probe", "servers.windows_event_export", "servers.catalog_scripts", "servers.run_catalog_script",
  "servers.list_directory", "servers.read_text", "servers.search_files", "servers.get_permissions",
  "servers.list_shares", "servers.create_folder", "servers.write_text_file", "servers.copy_path", "servers.move_path", "servers.delete_path", "servers.create_shared_folder", "servers.set_permissions",
  "servers.list_certificates", "servers.list_packages", "servers.pending_updates", "servers.linux_ssh_config", "servers.linux_web_inventory", "servers.linux_system_inventory", "servers.linux_security_inventory", "servers.linux_quota_inventory", "servers.linux_shares_inventory", "servers.linux_storage_inventory", "servers.linux_network_inventory", "servers.linux_log_inventory", "servers.linux_backup_inventory", "servers.linux_repositories_inventory", "servers.linux_hardening_inventory", "servers.linux_app_services_inventory", "servers.linux_tls_inventory", "servers.web_deploy_plan",
  "servers.list_firewall_rules", "servers.list_scheduled_tasks", "servers.iis_inventory", "servers.iis_publish_targets",
  "servers.windows_details", "servers.windows_features", "servers.windows_volumes", "servers.windows_hotfixes", "servers.windows_firewall_policy", "servers.windows_vss", "servers.windows_sessions", "servers.windows_network_profiles", "servers.windows_local_users", "servers.windows_update_compliance", "servers.windows_disks", "servers.windows_disk_quotas", "servers.windows_certificates", "servers.reboot_verification", "servers.reboot_required", "servers.time_sync", "servers.list_connections",
  "audit.search", "infra.overview",
  "runbooks.list", "operations.catalog", "operations.catalog_integrity", "operations.preview", "operations.list", "operations.request", "operations.cancel", "operations.retry",
];

test("capabilities: registro único cubre todas las herramientas MCP con metadatos y contrato uniforme", () => {
  const names = capabilities.map((capability) => capability.name);
  assert.equal(new Set(names).size, names.length);
  assert.deepEqual([...names].sort(), [...expectedNames].sort());

  const validPermissions = new Set(allPermissions);
  for (const capability of capabilities) {
    assert.ok(typeof capability.description === "string" && capability.description.length > 10);
    assert.ok(typeof capability.errorMessage === "string" && capability.errorMessage.length > 0);
    assert.ok(capability.inputSchema && typeof capability.inputSchema === "object" && !Array.isArray(capability.inputSchema));
    assert.equal(typeof capability.invoke, "function");
    if (Array.isArray(capability.permission)) {
      assert.ok(capability.permission.length > 0);
      assert.ok(capability.permission.every((permission) => validPermissions.has(permission)));
    } else if (capability.permission !== null) {
      assert.ok(validPermissions.has(capability.permission), `Permiso desconocido en ${capability.name}`);
    }
    assert.equal(getCapability(capability.name), capability);
  }
  assert.equal(getCapability("servers.no_existe"), null);
  assert.equal(getCapability("operations.request")?.permission, "actions:request");
  assert.equal(getCapability("actions.list")?.permission, null);
});

test("capabilities: MCP y REST comparten la validación de operaciones y ventanas", () => {
  const operationCapability = getCapability("operations.request");
  assert.ok(operationCapability);
  const mcpSchema = z.object(operationCapability.inputSchema);

  for (const schema of [operationRequestSchema, mcpSchema]) {
    const parsed = schema.parse({
      operationId: " windows.service.control ",
      serverId: randomUUID(),
      params: { serviceName: "Spooler", action: "start" },
      justification: "  Motivo documentado  ",
      ticket: "  INC-2048  ",
    });
    assert.equal(parsed.operationId, "windows.service.control");
    assert.equal(parsed.justification, "Motivo documentado");
    assert.equal(parsed.ticket, "INC-2048");
    assert.equal(schema.safeParse({ operationId: "x", serverId: randomUUID(), justification: "Motivo", ticket: "INC 1" }).success, false);
    assert.equal(schema.safeParse({ operationId: "x", serverId: randomUUID(), justification: "x".repeat(501), ticket: "INC-1" }).success, false);
    assert.equal(schema.safeParse({ operationId: "x", serverId: randomUUID(), justification: "Motivo", ticket: "x".repeat(101) }).success, false);
    assert.equal(schema.safeParse({ operationId: "x", serverId: randomUUID(), justification: "   ", ticket: "INC-1" }).success, false);
  }

  const window = operationWindowInputSchema.parse({
    name: "  Mantenimiento  ",
    kind: "maintenance",
    startsAt: "2026-12-27T00:00:00Z",
    endsAt: "2026-12-27T01:00:00Z",
  });
  assert.equal(window.name, "Mantenimiento");
  assert.equal(operationWindowInputSchema.safeParse({ name: "x", kind: "otro", startsAt: "a", endsAt: "b" }).success, false);

  const exported = auditExportQuerySchema.parse({ eventType: " operation.requested ", limit: "25" });
  assert.equal(exported.eventType, "operation.requested");
  assert.equal(exported.format, "jsonl");
  assert.equal(exported.limit, 25);
  assert.equal(auditExportQuerySchema.safeParse({ eventType: "bad type" }).success, false);
});

test("capabilities: invoke valida entrada y delega en el handler a través de la interface", async () => {
  const calls = [];
  const capability = defineCapability({
    name: "demo.echo",
    description: "Capability de prueba para validar el contrato.",
    permission: null,
    inputSchema: { value: z.string().trim().min(1) },
    errorMessage: "No se pudo ejecutar demo",
    handler: async (args, context) => {
      calls.push({ args, user: context.user });
      return args.value;
    },
  });
  const user = { id: randomUUID(), role: "operator" };
  assert.equal(await capability.invoke({ value: "  hola  " }, { user, infrastructure: {}, cloud: {} }), "hola");
  assert.equal(calls.length, 1);
  await assert.rejects(() => capability.invoke({ value: "   " }, { user, infrastructure: {}, cloud: {} }));

  const findPort = getCapability("servers.find_port");
  assert.ok(findPort);
  const received = [];
  const serverId = randomUUID();
  await findPort.invoke({ serverId, port: 3000 }, {
    user,
    cloud: {},
    infrastructure: {
      async findPort(caller, requestedServerId, port) {
        received.push([caller, requestedServerId, port]);
        return null;
      },
    },
  });
  assert.deepEqual(received, [[user, serverId, 3000]]);
  await assert.rejects(() => findPort.invoke({ serverId, port: 70000 }, { user, cloud: {}, infrastructure: {} }));

  const operationRequest = getCapability("operations.request");
  assert.ok(operationRequest);
  const reader = { id: randomUUID(), role: "reader", permissionOverrides: {} };
  await assert.rejects(
    () => operationRequest.invoke({ operationId: "demo", serverId: randomUUID(), justification: "Motivo", ticket: "INC-1" }, { user: reader, cloud: {}, infrastructure: {} }),
    /No tienes permiso/,
  );
  const gated = defineCapability({
    name: "demo.gated",
    description: "Capability con permiso declarado.",
    permission: "actions:approve",
    inputSchema: {},
    errorMessage: "No se pudo ejecutar demo gated",
    handler: async () => "ok",
  });
  const approver = { id: randomUUID(), role: "admin", permissionOverrides: {} };
  assert.equal(await gated.invoke({}, { user: approver, cloud: {}, infrastructure: {} }), "ok");
  await assert.rejects(() => gated.invoke({}, { user, cloud: {}, infrastructure: {} }), /No tienes permiso/);
});
