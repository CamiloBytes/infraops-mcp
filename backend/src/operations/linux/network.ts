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

const netplanNameSchema = z.string().trim().regex(/^[a-z0-9][a-z0-9_-]{0,31}$/, "El nombre netplan debe usar minúsculas, números, guion o guion bajo.");
const netplanApplySchema = z.object({
  name: netplanNameSchema,
  yaml: z.string().min(1, "Indica el YAML de netplan.").max(4000, "El YAML no puede superar 4000 caracteres.").refine((value) => !value.includes("\u0000") && !value.includes("\r"), "El YAML contiene caracteres no permitidos."),
  delaySeconds: z.number().int().min(30).max(600).optional(),
}).strict();
const netplanConfirmSchema = z.object({ name: netplanNameSchema }).strict();

type NetplanApplyParams = { name: string; yaml: string; delaySeconds?: number };
type NetplanConfirmParams = { name: string };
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
    title: "Configurar servidores DNS gestionados",
    description: "Administra hasta 3 servidores DNS validados: escribe /etc/systemd/resolved.conf.d/90-infraops-dns.conf y reinicia systemd-resolved cuando está activo, o configura ipv4/ipv6 DNS e ignore-auto-dns en las conexiones activas ethernet/wireless de NetworkManager con nmcli; con lista vacía retira el override. Restaura el estado anterior si falla. Requiere aprobación crítica.",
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
      "Solo se administra el DNS de InfraOps: drop-in 90-infraops-dns.conf en systemd-resolved o DNS de las conexiones activas ethernet/wireless en NetworkManager; no se modifican direcciones IP ni rutas.",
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
  defineOperation({
    id: "linux.network.netplan.apply",
    version: 1,
    title: "Aplicar configuración netplan con rollback automático",
    description: "Escribe un archivo /etc/netplan/90-infraops-<nombre>.yaml validado con netplan generate, aplica netplan apply y programa un rollback automático tras la ventana de confirmación; si no se confirma con linux.network.netplan.confirm, restaura la configuración anterior. Requiere aprobación crítica.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 60_000, maxAttempts: 1, supportsRollback: false,
    schema: netplanApplySchema,
    summarize: (params: NetplanApplyParams) => `Aplicar netplan ${params.name} (rollback automático en ${params.delaySeconds ?? 120} s si no se confirma)`,
    connectorCapability: "linux.network",
    examples: [{ name: "vlan100", yaml: "network:\n  version: 2\n  vlans:\n    vlan100:\n      id: 100\n      link: ens33\n      dhcp4: true\n", delaySeconds: 120 }],
    warnings: [
      "Un cambio de red puede cortar el acceso SSH; si no se confirma dentro de la ventana, el helper restaura la configuración anterior y reaplica netplan.",
      "Solo se administra el archivo 90-infraops-<nombre>.yaml; la configuración debe usar netplan (NetworkManager/ifcfg se gestionan fuera de esta operación).",
    ],
    async readState({ connector, server, credentials, params }) {
      const s = await connector.getLinuxNetplanState(server, credentials, String(params.name));
      const matches = s.present && (s.content ?? "").trim() === String(params.yaml).trim();
      const value = s.pending ? "pending" : matches ? "configured" : "absent";
      return {
        value,
        target: `netplan:${params.name}`,
        snapshot: { available: s.available, present: s.present, pending: s.pending, content: s.content, delaySeconds: params.delaySeconds ?? 120 },
      };
    },
    requestedValue: () => "pending",
    validateState(state) {
      const s = state.snapshot as { available?: boolean } | undefined;
      if (s?.available !== true) failPrecondition("netplan no está disponible en el servidor");
      if (state.value === "pending") failPrecondition("Ya existe un cambio netplan pendiente de confirmar");
      if (state.value === "configured") failPrecondition("La configuración netplan ya coincide con el YAML solicitado");
    },
    async apply({ connector, server, credentials, params }) {
      await connector.applyLinuxNetplan(server, credentials, String(params.name), String(params.yaml), Number(params.delaySeconds ?? 120));
    },
    resultExtras(state) {
      const s = state.snapshot as { delaySeconds?: number } | undefined;
      return { netplanState: state.value, netplanName: state.target.replace(/^netplan:/, ""), netplanConfirmWithinSeconds: s?.delaySeconds ?? 120 };
    },
  }),
  defineOperation({
    id: "linux.network.netplan.confirm",
    version: 1,
    title: "Confirmar configuración netplan pendiente",
    description: "Cancela el rollback automático de un cambio netplan aplicado y conserva la configuración nueva de forma permanente. Requiere aprobación crítica.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 30_000, maxAttempts: 1, supportsRollback: false,
    schema: netplanConfirmSchema,
    summarize: (params: NetplanConfirmParams) => `Confirmar y conservar configuración netplan ${params.name}`,
    connectorCapability: "linux.network",
    examples: [{ name: "vlan100" }],
    warnings: [
      "Confirmar conserva la configuración aplicada y elimina el rollback automático pendiente.",
      "Verifica la conectividad y los servicios antes de confirmar; si el cambio cortó el acceso, espera el rollback automático.",
    ],
    async readState({ connector, server, credentials, params }) {
      const s = await connector.getLinuxNetplanState(server, credentials, String(params.name));
      return {
        value: s.pending ? "pending" : s.present ? "confirmed" : "none",
        target: `netplan:${params.name}`,
        snapshot: { available: s.available, present: s.present, pending: s.pending },
      };
    },
    requestedValue: () => "confirmed",
    validateState(state) {
      const s = state.snapshot as { available?: boolean } | undefined;
      if (s?.available !== true) failPrecondition("netplan no está disponible en el servidor");
      if (state.value !== "pending") failPrecondition("No hay un cambio netplan pendiente de confirmar para ese nombre");
    },
    async apply({ connector, server, credentials, params }) {
      await connector.confirmLinuxNetplan(server, credentials, String(params.name));
    },
    resultExtras: (state) => ({ netplanState: state.value }),
  }),
];
