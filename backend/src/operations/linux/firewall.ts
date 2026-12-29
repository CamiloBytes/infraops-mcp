import { z } from "zod";
import type { LinuxFirewallConnector } from "../../interfaces/server-connector.js";
import type { ServerCredentials, ServerRecord } from "../../types/domain.js";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const firewallProtocolSchema = z.enum(["tcp", "udp"], { message: "El protocolo debe ser tcp o udp." });
const firewallPortSchema = z.object({
  port: z.number()
    .int("El puerto de firewall debe ser un entero.")
    .min(1, "El puerto de firewall debe estar entre 1 y 65535.")
    .max(65535, "El puerto de firewall debe estar entre 1 y 65535."),
  protocol: firewallProtocolSchema,
}).strict();

type FirewallPortParams = { port: number; protocol: "tcp" | "udp" };

function criticalSshPorts(serverPort: number): number[] {
  return [...new Set([serverPort, 22])];
}

function firewallSnapshot(snapshot: unknown): { backend: string; active: boolean } | null {
  if (!snapshot || typeof snapshot !== "object") return null;
  const record = snapshot as { backend?: unknown; active?: unknown };
  if (typeof record.active !== "boolean") return null;
  return { backend: typeof record.backend === "string" ? record.backend : "del servidor", active: record.active };
}

function assertFirewallActive(state: { snapshot?: unknown }): void {
  const snapshot = firewallSnapshot(state.snapshot);
  if (snapshot && !snapshot.active) {
    failPrecondition(`El firewall ${snapshot.backend} no está activo en el servidor; actívalo antes de gestionar reglas`);
  }
}

async function readFirewallPortState(
  connector: LinuxFirewallConnector,
  server: ServerRecord,
  credentials: ServerCredentials,
  params: Record<string, unknown>,
) {
  const rule: FirewallPortParams = { port: Number(params.port), protocol: params.protocol as "tcp" | "udp" };
  const state = await connector.getLinuxFirewallPortState(server, credentials, rule);
  return {
    value: state.present ? "present" : "absent",
    target: `firewall:${rule.protocol}:${rule.port}`,
    snapshot: { backend: state.backend, active: state.active },
  };
}

export const linuxFirewallOperations = [
  defineOperation({
    id: "linux.firewall.port.allow",
    version: 1,
    title: "Permitir puerto entrante en firewall Linux",
    description: "Agrega una regla entrante para permitir un puerto TCP o UDP en ufw o firewalld, verifica el estado posterior y revierte si falla. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: firewallPortSchema,
    summarize: (params: FirewallPortParams) => `Permitir tráfico ${params.protocol} entrante al puerto ${params.port} en el firewall`,
    connectorCapability: "linux.firewall",
    examples: [{ port: 8080, protocol: "tcp" }],
    warnings: [
      "Agrega una regla entrante permanente para cualquier origen en ufw o firewalld.",
      "El firewall debe estar activo en el servidor; activarlo es una operación separada.",
    ],
    async readState({ connector, server, credentials, params }) {
      return readFirewallPortState(connector, server, credentials, params);
    },
    requestedValue: () => "present",
    validateState(state) {
      assertFirewallActive(state);
      if (state.value !== "absent") failPrecondition("La regla de firewall ya permite ese puerto y protocolo");
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLinuxFirewallPortState(
        server,
        credentials,
        { port: Number(params.port), protocol: params.protocol as "tcp" | "udp" },
        value === "present",
      );
    },
  }),
  defineOperation({
    id: "linux.firewall.port.remove",
    version: 1,
    title: "Eliminar permiso de puerto en firewall Linux",
    description: "Elimina una regla entrante que permite un puerto TCP o UDP en ufw o firewalld, verifica el estado posterior y revierte si falla. Bloquea eliminar el permiso del puerto SSH. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: firewallPortSchema,
    summarize: (params: FirewallPortParams) => `Eliminar permiso de firewall para el puerto ${params.protocol}/${params.port}`,
    connectorCapability: "linux.firewall",
    examples: [{ port: 8080, protocol: "tcp" }],
    warnings: [
      "Elimina la regla permanente; verifica que el puerto no sea necesario para otro servicio antes de aprobar.",
      "El firewall debe estar activo en el servidor; activarlo es una operación separada.",
    ],
    async readState({ connector, server, credentials, params }) {
      return readFirewallPortState(connector, server, credentials, params);
    },
    requestedValue: () => "absent",
    validateState(state, { params, server }) {
      assertFirewallActive(state);
      if (state.value !== "present") failPrecondition("La regla de firewall no existe");
      const port = Number(params.port);
      if (criticalSshPorts(server.port).includes(port)) {
        failPrecondition(`No se puede eliminar una regla de firewall que permite el puerto de acceso SSH (${port})`);
      }
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLinuxFirewallPortState(
        server,
        credentials,
        { port: Number(params.port), protocol: params.protocol as "tcp" | "udp" },
        value === "present",
      );
    },
  }),
];
