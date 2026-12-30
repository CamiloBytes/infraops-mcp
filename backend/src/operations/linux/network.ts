import { isIP } from "node:net";
import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const dnsServerSchema = z.string().trim().refine((value) => isIP(value) !== 0, "Cada servidor DNS debe ser una IP IPv4 o IPv6 válida.");
const dnsSchema = z.object({
  servers: z.array(dnsServerSchema).max(3, "Máximo 3 servidores DNS."),
}).strict();

const cidrSchema = z.string().trim().regex(/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/, "Indica un CIDR IPv4 válido.")
  .refine((value) => { const prefix = Number(value.split("/")[1]); return Number.isInteger(prefix) && prefix >= 8 && prefix <= 32; }, "El prefijo debe estar entre /8 y /32 (no se permite ruta por defecto).");
const ipv4Schema = z.string().trim().refine((value) => isIP(value) === 4, "Indica una dirección IPv4 válida.");
const routeSchema = z.object({
  destination: cidrSchema,
  enabled: z.boolean(),
  gateway: ipv4Schema.optional(),
  device: z.string().trim().regex(/^[A-Za-z0-9_.:-]{1,15}$/, "La interfaz no es válida.").optional(),
}).strict().refine((value) => !value.enabled || Boolean(value.gateway), { message: "Indica el gateway de la ruta." });

type DnsParams = { servers: string[] };
type RouteParams = { destination: string; enabled: boolean; gateway?: string; device?: string };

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
  defineOperation({
    id: "linux.network.route.set",
    version: 1,
    title: "Agregar o retirar ruta IPv4 estática",
    description: "Agrega o retira una ruta IPv4 no predeterminada (prefijo /8 a /32) mediante el helper root controlado, verifica su presencia exacta y restaura la ruta anterior si falla. La ruta es de runtime (no persiste tras reinicio). Requiere aprobación crítica.",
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
    schema: routeSchema,
    summarize: (params: RouteParams) => `${params.enabled ? "Agregar" : "Retirar"} ruta ${params.destination}${params.gateway ? ` vía ${params.gateway}` : ""}`,
    connectorCapability: "linux.network",
    examples: [{ destination: "10.20.0.0/16", enabled: true, gateway: "192.168.243.1", device: "eth0" }],
    warnings: [
      "La ruta se aplica en runtime con iproute2 y no se persiste tras reiniciar el servidor.",
      "Se bloquean rutas por defecto (/0); la ruta previa se guarda para rollback.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxNetworkRouteState(server, credentials, String(params.destination));
      return {
        value: state.present ? "present" : "absent",
        target: `route:${params.destination}`,
        snapshot: { available: state.available, present: state.present, content: state.content },
      };
    },
    requestedValue: (params) => params.enabled === true ? "present" : "absent",
    validateState(state, { params }) {
      const snapshot = state.snapshot as { available?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("iproute2 no está disponible en el servidor");
      if (params.enabled === true && state.value === "present") failPrecondition("Ya existe una ruta para ese destino");
      if (params.enabled === false && state.value !== "present") failPrecondition("La ruta no existe");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const snapshot = options.snapshot as { present?: boolean; content?: string | null } | undefined;
      const destination = String(params.destination);
      if (options.revert) {
        if (snapshot?.present && snapshot.content) await connector.restoreLinuxNetworkRoute(server, credentials, destination, snapshot.content);
        else await connector.removeLinuxNetworkRoute(server, credentials, destination);
        return;
      }
      if (params.enabled === true) await connector.setLinuxNetworkRoute(server, credentials, destination, String(params.gateway), params.device ? String(params.device) : null);
      else await connector.removeLinuxNetworkRoute(server, credentials, destination);
    },
    resultExtras: (state) => ({ routeState: state.value }),
  }),
];
