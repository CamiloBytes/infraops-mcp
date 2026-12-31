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
const topologyInterfaceNameSchema = z.string().trim().min(1, "Indica el nombre de la interfaz.").max(15, "El nombre de interfaz no puede superar 15 caracteres.")
  .regex(/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/, "Usa un nombre de interfaz Linux válido (máx. 15 caracteres).")
  .refine((value) => !value.includes(".."), "El nombre de interfaz no es válido.");
const topologySetSchema = z.object({
  name: topologyInterfaceNameSchema,
  enabled: z.boolean(),
}).strict();
const vlanSetSchema = z.object({
  name: topologyInterfaceNameSchema,
  parent: topologyInterfaceNameSchema,
  vlanId: z.number().int("El VLAN id debe ser un entero.").min(1, "El VLAN id debe estar entre 1 y 4094.").max(4094, "El VLAN id debe estar entre 1 y 4094."),
  enabled: z.boolean(),
}).strict().refine((value) => value.name !== value.parent, { message: "La interfaz VLAN y su padre deben ser distintas.", path: ["name"] });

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
  defineOperation({
    id: "linux.network.vlan.set",
    version: 1,
    title: "Crear o retirar interfaz VLAN Linux",
    description: "Crea o retira una interfaz VLAN gestionada mediante NetworkManager (nmcli), ifcfg (RHEL/SUSE) o ifupdown (Debian) según el proveedor activo del host, valida que la interfaz aparezca, verifica el estado posterior y revierte si falla. Requiere aprobación crítica.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 60_000, maxAttempts: 1, supportsRollback: true,
    schema: vlanSetSchema,
    summarize: (params: { name: string; parent: string; vlanId: number; enabled: boolean }) => `${params.enabled ? "Crear" : "Retirar"} VLAN ${params.name} (padre ${params.parent}, id ${params.vlanId})`,
    connectorCapability: "linux.network",
    examples: [{ name: "io-vlan99", parent: "ens160", vlanId: 99, enabled: true }],
    warnings: [
      "Crear interfaces virtuales puede afectar la red del servidor; las VLAN no se asignan a un puerto físico automáticamente.",
      "En ifupdown la VLAN debe llamarse <padre>.<id> (por ejemplo ens33.99).",
      "Requiere dos aprobaciones distintas.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxNetworkTopologyState(server, credentials, "vlan", String(params.name));
      return { value: state.exists ? "present" : "absent", target: `network_vlan:${params.name}`, snapshot: { ...state, parent: params.parent, vlanId: params.vlanId } };
    },
    requestedValue: (params) => params.enabled === true ? "present" : "absent",
    validateState(state, { params }) {
      const snapshot = state.snapshot as { available?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("No hay proveedor de red soportado (NetworkManager, ifcfg o ifupdown)");
      if (params.enabled === true && state.value === "present") failPrecondition("Ya existe una interfaz VLAN con ese nombre");
      if (params.enabled !== true && state.value !== "present") failPrecondition("La interfaz VLAN no existe");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const snapshot = options.snapshot as { exists?: boolean } | undefined;
      await connector.setLinuxNetworkTopology(server, credentials, {
        kind: "vlan", name: String(params.name),
        enabled: options.revert ? snapshot?.exists === true : params.enabled === true,
        parent: String(params.parent), vlanId: Number(params.vlanId),
      });
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { provider?: string | null } | undefined;
      return { networkTopologyKind: "vlan", networkInterface: state.target.replace(/^network_vlan:/, ""), networkProvider: snapshot?.provider ?? null };
    },
  }),
  defineOperation({
    id: "linux.network.bridge.set",
    version: 1,
    title: "Crear o retirar puente Linux",
    description: "Crea o retira un puente gestionado con NetworkManager (nmcli), ifcfg (RHEL/SUSE) o ifupdown (Debian), verifica la interfaz y revierte si falla. Requiere aprobación crítica.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 60_000, maxAttempts: 1, supportsRollback: true,
    schema: topologySetSchema,
    summarize: (params: { name: string; enabled: boolean }) => `${params.enabled ? "Crear" : "Retirar"} puente ${params.name}`,
    connectorCapability: "linux.network",
    examples: [{ name: "io-br0", enabled: true }],
    warnings: [
      "El puente se crea sin puertos asignados; añadir interfaces puede afectar la conectividad.",
      "Requiere dos aprobaciones distintas.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxNetworkTopologyState(server, credentials, "bridge", String(params.name));
      return { value: state.exists ? "present" : "absent", target: `network_bridge:${params.name}`, snapshot: { ...state } };
    },
    requestedValue: (params) => params.enabled === true ? "present" : "absent",
    validateState(state, { params }) {
      const snapshot = state.snapshot as { available?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("No hay proveedor de red soportado (NetworkManager, ifcfg o ifupdown)");
      if (params.enabled === true && state.value === "present") failPrecondition("Ya existe un puente con ese nombre");
      if (params.enabled !== true && state.value !== "present") failPrecondition("El puente no existe");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const snapshot = options.snapshot as { exists?: boolean } | undefined;
      await connector.setLinuxNetworkTopology(server, credentials, {
        kind: "bridge", name: String(params.name), enabled: options.revert ? snapshot?.exists === true : params.enabled === true,
      });
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { provider?: string | null } | undefined;
      return { networkTopologyKind: "bridge", networkInterface: state.target.replace(/^network_bridge:/, ""), networkProvider: snapshot?.provider ?? null };
    },
  }),
  defineOperation({
    id: "linux.network.bond.set",
    version: 1,
    title: "Crear o retirar bond Linux",
    description: "Crea o retira una interfaz bond (modo active-backup, miimon 100) gestionada con NetworkManager (nmcli), ifcfg (RHEL/SUSE) o ifupdown (Debian), verifica la interfaz y revierte si falla. Requiere aprobación crítica.",
    os: "linux", connector: "ssh", permission: "actions:request", approvalPermission: "actions:approve", risk: "change_critical", requiresApproval: true, supportsDryRun: true, timeoutMs: 60_000, maxAttempts: 1, supportsRollback: true,
    schema: topologySetSchema,
    summarize: (params: { name: string; enabled: boolean }) => `${params.enabled ? "Crear" : "Retirar"} bond ${params.name}`,
    connectorCapability: "linux.network",
    examples: [{ name: "io-bond0", enabled: true }],
    warnings: [
      "El bond se crea sin esclavos asignados; añadir interfaces puede afectar la conectividad.",
      "Requiere dos aprobaciones distintas.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxNetworkTopologyState(server, credentials, "bond", String(params.name));
      return { value: state.exists ? "present" : "absent", target: `network_bond:${params.name}`, snapshot: { ...state } };
    },
    requestedValue: (params) => params.enabled === true ? "present" : "absent",
    validateState(state, { params }) {
      const snapshot = state.snapshot as { available?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("No hay proveedor de red soportado (NetworkManager, ifcfg o ifupdown)");
      if (params.enabled === true && state.value === "present") failPrecondition("Ya existe un bond con ese nombre");
      if (params.enabled !== true && state.value !== "present") failPrecondition("El bond no existe");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const snapshot = options.snapshot as { exists?: boolean } | undefined;
      await connector.setLinuxNetworkTopology(server, credentials, {
        kind: "bond", name: String(params.name), enabled: options.revert ? snapshot?.exists === true : params.enabled === true,
      });
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { provider?: string | null } | undefined;
      return { networkTopologyKind: "bond", networkInterface: state.target.replace(/^network_bond:/, ""), networkProvider: snapshot?.provider ?? null };
    },
  }),
];
