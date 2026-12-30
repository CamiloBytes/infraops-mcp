import { isIP } from "node:net";
import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const dnsServerSchema = z.string().trim().refine((value) => isIP(value) !== 0, "Cada servidor DNS debe ser una IP IPv4 o IPv6 válida.");
const dnsSchema = z.object({
  servers: z.array(dnsServerSchema).max(3, "Máximo 3 servidores DNS."),
}).strict();

type DnsParams = { servers: string[] };

function desiredContent(servers: readonly string[]): string | null {
  if (!servers.length) return null;
  return `[Resolve]\nDNS=${servers.join(" ")}\nDomains=~.\n`;
}

export const linuxNetworkOperations = [
  defineOperation({
    id: "linux.network.dns.set",
    version: 1,
    title: "Configurar servidores DNS con systemd-resolved",
    description: "Escribe un drop-in administrado en /etc/systemd/resolved.conf.d/90-infraops-dns.conf, reinicia systemd-resolved, limpia caché y verifica el contenido; con lista vacía retira el override. Restaura el contenido anterior si falla. Requiere aprobación crítica.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: dnsSchema,
    summarize: (params: DnsParams) => params.servers.length ? `Configurar DNS ${params.servers.join(", ")}` : "Retirar override DNS de InfraOps",
    connectorCapability: "linux.network",
    examples: [{ servers: ["1.1.1.1", "8.8.8.8"] }, { servers: [] }],
    warnings: [
      "Cambiar los servidores DNS puede afectar la resolución de nombres del servidor.",
      "Solo se administra el drop-in 90-infraops-dns.conf; el resto de la configuración de red no se modifica.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxNetworkDnsState(server, credentials);
      const desired = desiredContent(params.servers as string[]);
      const current = state.present ? (state.content ?? "").trim() : null;
      const desiredText = desired ? desired.trim() : null;
      const value = current === null ? "default" : current === desiredText ? "configured" : "custom";
      return {
        value,
        target: "network:dns",
        snapshot: { available: state.available, present: state.present, content: state.content },
      };
    },
    requestedValue: (params) => (params.servers as string[]).length ? "configured" : "default",
    validateState(state, { params }) {
      const snapshot = state.snapshot as { available?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("systemd-resolved no está activo o resolvectl no está disponible en el servidor");
      if (state.value === "configured" && (params.servers as string[]).length) failPrecondition("La configuración DNS ya coincide con los servidores solicitados");
      if (state.value === "default" && !(params.servers as string[]).length) failPrecondition("El override DNS de InfraOps ya está retirado");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const snapshot = options.snapshot as { present?: boolean; content?: string | null } | undefined;
      if (options.revert) {
        await connector.setLinuxNetworkDns(server, credentials, snapshot?.present && snapshot.content ? snapshot.content : null);
        return;
      }
      await connector.setLinuxNetworkDns(server, credentials, desiredContent(params.servers as string[]));
    },
    resultExtras: (state) => ({ dnsState: state.value }),
  }),
];
