import { z } from "zod";
import type { FirewallRuleSnapshot, WindowsFirewallProfileName } from "../../interfaces/server-connector.js";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const noWildcards = (value: string) => !/[\u0000-\u001f\u007f*?]/.test(value);
const firewallRuleNameSchema = z.string().trim().min(1, "Indica el nombre de la regla de firewall.").max(200)
  .refine(noWildcards, "El nombre de la regla no puede contener comodines ni caracteres de control.");

const firewallRuleSchema = z.object({
  ruleName: firewallRuleNameSchema,
  enabled: z.boolean(),
}).strict();
const firewallRuleDeleteSchema = z.object({
  ruleName: firewallRuleNameSchema,
}).strict();
const firewallRuleUpdateSchema = z.object({
  ruleName: firewallRuleNameSchema,
  action: z.enum(["allow", "block"], { message: "La acción debe ser allow o block." }).optional(),
  profile: z.enum(["any", "domain", "private", "public"], { message: "El perfil debe ser any, domain, private o public." }).optional(),
}).strict().refine((value) => value.action !== undefined || value.profile !== undefined, {
  message: "Indica al menos una propiedad a modificar (action o profile).",
});
const firewallRuleCreateSchema = z.object({
  ruleName: firewallRuleNameSchema,
  direction: z.enum(["inbound", "outbound"], { message: "La dirección debe ser inbound o outbound." }),
  action: z.enum(["allow", "block"], { message: "La acción debe ser allow o block." }),
  protocol: z.enum(["tcp", "udp", "icmpv4"], { message: "El protocolo debe ser tcp, udp o icmpv4." }),
  localPort: z.string().trim().regex(/^\d{1,5}$/, "El puerto local debe ser un número entre 1 y 65535.").optional(),
  profile: z.enum(["any", "domain", "private", "public"], { message: "El perfil debe ser any, domain, private o public." }),
}).strict().superRefine((input, context) => {
  if (input.localPort !== undefined) {
    const port = Number(input.localPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      context.addIssue({ code: "custom", path: ["localPort"], message: "El puerto local debe estar entre 1 y 65535." });
    }
    if (input.protocol === "icmpv4") {
      context.addIssue({ code: "custom", path: ["localPort"], message: "ICMPv4 no usa puerto local." });
    }
  }
});

const windowsFirewallProfileSchema = z.enum(["domain", "private", "public"], { message: "El perfil debe ser domain, private o public." });
const firewallProfileEnabledSchema = z.object({
  profile: windowsFirewallProfileSchema,
  enabled: z.boolean(),
}).strict();
const firewallProfileDefaultsSchema = z.object({
  profile: windowsFirewallProfileSchema,
  defaultInboundAction: z.enum(["allow", "block"], { message: "La acción entrante debe ser allow o block." }).optional(),
  defaultOutboundAction: z.enum(["allow", "block"], { message: "La acción saliente debe ser allow o block." }).optional(),
}).strict().refine((value) => value.defaultInboundAction !== undefined || value.defaultOutboundAction !== undefined, {
  message: "Indica al menos una acción por defecto a modificar (defaultInboundAction o defaultOutboundAction).",
});
const firewallProfileLoggingSchema = z.object({
  profile: windowsFirewallProfileSchema,
  logBlocked: z.boolean().optional(),
  logAllowed: z.boolean().optional(),
  logMaxSizeKilobytes: z.number().int("El tamaño del log debe ser un entero.").min(1, "El tamaño del log debe estar entre 1 y 32767 KB.").max(32767, "El tamaño del log debe estar entre 1 y 32767 KB.").optional(),
}).strict().refine((value) => value.logBlocked !== undefined || value.logAllowed !== undefined || value.logMaxSizeKilobytes !== undefined, {
  message: "Indica al menos una opción de logging a modificar.",
});
const networkProfileCategorySchema = z.object({
  interfaceIndex: z.number().int("El índice de interfaz debe ser un entero.").min(1, "El índice de interfaz debe estar entre 1 y 9999.").max(9999, "El índice de interfaz debe estar entre 1 y 9999."),
  category: z.enum(["private", "public"], { message: "La categoría debe ser private o public." }),
}).strict();

function criticalFirewallPorts(serverPort: number): number[] {
  return [...new Set([serverPort, 3389, 5985, 5986])];
}

function portSpecCoversCritical(spec: string | null | undefined, criticalPorts: number[]): boolean {
  const value = (spec ?? "").trim();
  if (!value || value === "*" || value.toLowerCase() === "any") return true;
  return value.split(",").some((part) => {
    const trimmed = part.trim();
    if (/^\d+$/.test(trimmed)) return criticalPorts.includes(Number(trimmed));
    const range = trimmed.match(/^(\d+)-(\d+)$/);
    if (!range) return false;
    const start = Number(range[1]);
    const end = Number(range[2]);
    return criticalPorts.some((port) => port >= start && port <= end);
  });
}

function firewallRuleCoversCriticalInbound(snapshot: FirewallRuleSnapshot, serverPort: number): boolean {
  const direction = (snapshot.direction ?? "").toLowerCase();
  const protocol = (snapshot.protocol ?? "").toLowerCase();
  if (!direction.includes("inbound")) return false;
  if (protocol && !protocol.includes("tcp") && !protocol.includes("any")) return false;
  return portSpecCoversCritical(snapshot.localPort, criticalFirewallPorts(serverPort));
}

function isCriticalFirewallAllowRule(snapshot: FirewallRuleSnapshot, serverPort: number): boolean {
  const action = (snapshot.action ?? "").toLowerCase();
  return action === "allow" && firewallRuleCoversCriticalInbound(snapshot, serverPort);
}

function assertSafeFirewallOperation(
  operationId: string,
  params: Record<string, unknown>,
  state: { snapshot?: unknown },
  serverPort: number,
): void {
  if (operationId === "windows.firewall.rule.create") {
    const direction = String(params.direction);
    const action = String(params.action);
    const protocol = String(params.protocol);
    if (direction === "inbound" && action === "block" && (protocol === "tcp" || protocol === "udp")) {
      const localPort = params.localPort === undefined ? undefined : String(params.localPort);
      if (!localPort) failPrecondition("Una regla de bloqueo entrante debe indicar un puerto local concreto");
      if (portSpecCoversCritical(localPort, criticalFirewallPorts(serverPort))) {
        failPrecondition("No se puede crear una regla de bloqueo entrante que cubra un puerto de acceso crítico (WinRM/RDP)");
      }
    }
    return;
  }
  if (operationId === "windows.firewall.rule.update") {
    const snapshot = state.snapshot as FirewallRuleSnapshot | undefined;
    if (snapshot && params.action === "block" && firewallRuleCoversCriticalInbound(snapshot, serverPort)) {
      failPrecondition("No se puede cambiar a bloqueo una regla que cubre un puerto de acceso crítico (WinRM/RDP)");
    }
    return;
  }
  if (operationId === "windows.firewall.rule.set_enabled" && params.enabled === false) {
    const snapshot = state.snapshot as FirewallRuleSnapshot | undefined;
    if (snapshot && isCriticalFirewallAllowRule(snapshot, serverPort)) {
      failPrecondition("No se puede deshabilitar una regla que permite un puerto de acceso crítico (WinRM/RDP)");
    }
    return;
  }
  if (operationId === "windows.firewall.rule.delete") {
    const snapshot = state.snapshot as FirewallRuleSnapshot | undefined;
    if (snapshot && isCriticalFirewallAllowRule(snapshot, serverPort)) {
      failPrecondition("No se puede eliminar una regla que permite un puerto de acceso crítico (WinRM/RDP)");
    }
  }
}

export const windowsFirewallOperations = [
  defineOperation({
    id: "windows.firewall.rule.set_enabled",
    version: 1,
    title: "Activar o desactivar regla de firewall",
    description: "Cambia el estado habilitado de una regla de Windows Firewall existente. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    supportsRollback: true,
    schema: firewallRuleSchema,
    summarize: (params: { ruleName: string; enabled: boolean }) => `${params.enabled ? "Activar" : "Desactivar"} regla de firewall "${params.ruleName}"`,
    connectorCapability: "windows.firewall",
    async readState({ connector, server, credentials, params }) {
      const ruleName = String(params.ruleName);
      const state = await connector.getFirewallRuleState(server, credentials, ruleName);
      const snapshot = await connector.getFirewallRuleSnapshot(server, credentials, ruleName);
      return { value: state.enabled, target: `firewall:${ruleName}`, snapshot };
    },
    requestedValue: (params) => Boolean(params.enabled),
    validateState(state, { params, server }) {
      assertSafeFirewallOperation("windows.firewall.rule.set_enabled", params, state, server.port);
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setFirewallRuleEnabled(server, credentials, String(params.ruleName), value === true);
    },
  }),
  defineOperation({
    id: "windows.firewall.rule.delete",
    version: 1,
    title: "Eliminar regla de firewall",
    description: "Elimina una regla existente de Windows Firewall guardando un snapshot previo para recrearla si falla la verificación. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: firewallRuleDeleteSchema,
    summarize: (params: { ruleName: string }) => `Eliminar regla de firewall "${params.ruleName}"`,
    connectorCapability: "windows.firewall",
    async readState({ connector, server, credentials, params }) {
      const ruleName = String(params.ruleName);
      const state = await connector.firewallRuleExists(server, credentials, ruleName);
      if (state.count > 1) throw new Error(`El nombre de la regla de firewall "${ruleName}" es ambiguo`);
      if (!state.exists) return { value: "absent", target: `firewall:${ruleName}` };
      const snapshot = await connector.getFirewallRuleSnapshot(server, credentials, ruleName);
      return { value: "present", target: `firewall:${ruleName}`, snapshot };
    },
    requestedValue: () => "absent",
    validateState(state, { params, server }) {
      if (state.value !== "present") failPrecondition("La regla de firewall no existe");
      assertSafeFirewallOperation("windows.firewall.rule.delete", params, state, server.port);
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) {
        if (!options.snapshot || typeof options.snapshot !== "object") throw new Error("No hay snapshot para revertir la regla de firewall");
        await connector.restoreFirewallRule(server, credentials, options.snapshot as FirewallRuleSnapshot);
        return;
      }
      await connector.deleteFirewallRule(server, credentials, String(params.ruleName));
    },
  }),
  defineOperation({
    id: "windows.firewall.rule.update",
    version: 1,
    title: "Modificar acción o perfil de regla de firewall",
    description: "Cambia la acción (allow/block) o el perfil de una regla existente de Windows Firewall guardando snapshot para rollback. Protege puertos críticos de administración. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    supportsRollback: true,
    schema: firewallRuleUpdateSchema,
    summarize: (params: { ruleName: string; action?: string; profile?: string }) => `Modificar regla de firewall "${params.ruleName}"${params.action ? ` a acción ${params.action}` : ""}${params.profile ? ` con perfil ${params.profile}` : ""}`,
    connectorCapability: "windows.firewall",
    async readState({ connector, server, credentials, params }) {
      const ruleName = String(params.ruleName);
      const state = await connector.firewallRuleExists(server, credentials, ruleName);
      if (state.count > 1) throw new Error(`El nombre de la regla de firewall "${ruleName}" es ambiguo`);
      if (!state.exists) return { value: "absent", target: `firewall:${ruleName}` };
      const snapshot = await connector.getFirewallRuleSnapshot(server, credentials, ruleName);
      const action = (snapshot.action ?? "").toLowerCase();
      const profile = (snapshot.profile ?? "").toLowerCase();
      return { value: `${action}|${profile}`, target: `firewall:${ruleName}`, snapshot };
    },
    requestedValue(params, currentValue) {
      if (currentValue === undefined) return "";
      const [currentAction, currentProfile] = String(currentValue).split("|");
      const nextAction = params.action !== undefined ? String(params.action) : currentAction;
      const nextProfile = params.profile !== undefined ? String(params.profile) : currentProfile;
      return `${nextAction}|${nextProfile}`;
    },
    validateState(state, { params, server }) {
      if (state.value === "absent") failPrecondition("La regla de firewall no existe");
      assertSafeFirewallOperation("windows.firewall.rule.update", params, state, server.port);
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const ruleName = String(params.ruleName);
      if (options.revert) {
        if (!options.snapshot || typeof options.snapshot !== "object") throw new Error("No hay snapshot para revertir la regla de firewall");
        await connector.restoreFirewallRule(server, credentials, options.snapshot as FirewallRuleSnapshot);
        return;
      }
      await connector.updateFirewallRule(server, credentials, ruleName, {
        ...(params.action !== undefined ? { action: params.action as "allow" | "block" } : {}),
        ...(params.profile !== undefined ? { profile: params.profile as "any" | "domain" | "private" | "public" } : {}),
      });
    },
  }),
  defineOperation({
    id: "windows.firewall.rule.create",
    version: 1,
    title: "Crear regla de firewall",
    description: "Crea una regla entrante o saliente de Windows Firewall con parámetros estructurados. Si falla la verificación posterior, elimina la regla creada. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: firewallRuleCreateSchema,
    summarize: (params: { ruleName: string; direction: string; action: string; protocol: string; localPort?: string; profile: string }) => `Crear regla de firewall "${params.ruleName}" (${params.direction}/${params.action} ${params.protocol}${params.localPort ? ` ${params.localPort}` : ""}, perfil ${params.profile})`,
    connectorCapability: "windows.firewall",
    async readState({ connector, server, credentials, params }) {
      const ruleName = String(params.ruleName);
      const state = await connector.firewallRuleExists(server, credentials, ruleName);
      if (state.count > 1) throw new Error(`El nombre de la regla de firewall "${ruleName}" es ambiguo`);
      return { value: state.exists ? "present" : "absent", target: `firewall:${ruleName}` };
    },
    requestedValue: () => "present",
    validateState(state, { params, server }) {
      if (state.value !== "absent") failPrecondition("Ya existe una regla de firewall con ese nombre");
      assertSafeFirewallOperation("windows.firewall.rule.create", params, state, server.port);
    },
    async apply({ connector, server, credentials, params }, value, options) {
      const ruleName = String(params.ruleName);
      if (options.revert) {
        if (value === "present") return;
        await connector.deleteFirewallRule(server, credentials, ruleName);
        return;
      }
      await connector.createFirewallRule(server, credentials, {
        ruleName,
        direction: String(params.direction) as "inbound" | "outbound",
        action: String(params.action) as "allow" | "block",
        protocol: String(params.protocol) as "tcp" | "udp" | "icmpv4",
        ...(params.localPort !== undefined ? { localPort: String(params.localPort) } : {}),
        profile: String(params.profile) as "any" | "domain" | "private" | "public",
      });
    },
  }),
  defineOperation({
    id: "windows.firewall.profile.set_enabled",
    version: 1,
    title: "Habilitar o deshabilitar perfil de firewall",
    description: "Cambia el estado habilitado (Enabled) de un perfil de Windows Firewall (Domain/Private/Public) con verificación y rollback. Bloquea deshabilitar el último perfil habilitado. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: firewallProfileEnabledSchema,
    summarize: (params: { profile: string; enabled: boolean }) => `${params.enabled ? "Habilitar" : "Deshabilitar"} perfil de firewall "${params.profile}"`,
    connectorCapability: "windows.firewall",
    async readState({ connector, server, credentials, params }) {
      const profile = String(params.profile) as WindowsFirewallProfileName;
      const profiles = await connector.listWindowsFirewallProfiles(server, credentials);
      const current = profiles.find((item) => item.profile === profile);
      if (!current) throw new Error(`No se encontró el perfil de firewall "${profile}"`);
      const otherEnabledCount = profiles.filter((item) => item.profile !== profile && item.enabled).length;
      return { value: current.enabled, target: `firewall_profile:${profile}`, snapshot: { profile: current, otherEnabledCount } };
    },
    requestedValue: (params) => Boolean(params.enabled),
    validateState(state, { params }) {
      if (params.enabled === false) {
        const snapshot = state.snapshot as { otherEnabledCount?: number } | undefined;
        if ((snapshot?.otherEnabledCount ?? 0) === 0) {
          failPrecondition("No se puede deshabilitar el último perfil de firewall habilitado");
        }
      }
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setWindowsFirewallProfileEnabled(server, credentials, String(params.profile) as WindowsFirewallProfileName, value === true);
    },
  }),
  defineOperation({
    id: "windows.firewall.profile.set_defaults",
    version: 1,
    title: "Modificar acciones por defecto de perfil de firewall",
    description: "Cambia las acciones por defecto de entrada/salida (DefaultInboundAction/DefaultOutboundAction) de un perfil de Windows Firewall con snapshot y rollback. No permite abrir todo el tráfico entrante por defecto. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: firewallProfileDefaultsSchema,
    summarize: (params: { profile: string; defaultInboundAction?: string; defaultOutboundAction?: string }) => `Modificar acciones por defecto del perfil "${params.profile}"${params.defaultInboundAction ? ` entrada=${params.defaultInboundAction}` : ""}${params.defaultOutboundAction ? ` salida=${params.defaultOutboundAction}` : ""}`,
    connectorCapability: "windows.firewall",
    async readState({ connector, server, credentials, params }) {
      const profile = String(params.profile) as WindowsFirewallProfileName;
      const state = await connector.getWindowsFirewallProfileState(server, credentials, profile);
      return { value: `${state.defaultInboundAction}|${state.defaultOutboundAction}`, target: `firewall_profile:${profile}`, snapshot: state };
    },
    requestedValue(params, currentValue) {
      const [currentInbound, currentOutbound] = String(currentValue ?? "block|allow").split("|");
      const inbound = params.defaultInboundAction !== undefined ? String(params.defaultInboundAction) : currentInbound;
      const outbound = params.defaultOutboundAction !== undefined ? String(params.defaultOutboundAction) : currentOutbound;
      return `${inbound}|${outbound}`;
    },
    validateState(_state, { params }) {
      if (params.defaultInboundAction === "allow") {
        failPrecondition("No se permite abrir por defecto todo el tráfico entrante; crea reglas específicas");
      }
    },
    async apply({ connector, server, credentials, params }, value) {
      const [inbound, outbound] = String(value).split("|");
      if ((inbound !== "allow" && inbound !== "block") || (outbound !== "allow" && outbound !== "block")) {
        throw new Error("Las acciones por defecto del perfil de firewall no son válidas");
      }
      await connector.setWindowsFirewallProfileDefaults(server, credentials, String(params.profile) as WindowsFirewallProfileName, {
        defaultInboundAction: inbound,
        defaultOutboundAction: outbound,
      });
    },
  }),
  defineOperation({
    id: "windows.firewall.profile.set_logging",
    version: 1,
    title: "Configurar logging de perfil de firewall",
    description: "Configura el registro de bloqueos/permitidos y tamaño máximo del log de un perfil de Windows Firewall con snapshot y rollback. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    supportsRollback: true,
    schema: firewallProfileLoggingSchema,
    summarize: (params: { profile: string; logBlocked?: boolean; logAllowed?: boolean; logMaxSizeKilobytes?: number }) => `Configurar logging del perfil de firewall "${params.profile}"${params.logBlocked !== undefined ? ` logBlocked=${String(params.logBlocked)}` : ""}${params.logAllowed !== undefined ? ` logAllowed=${String(params.logAllowed)}` : ""}${params.logMaxSizeKilobytes !== undefined ? ` tamaño=${params.logMaxSizeKilobytes}KB` : ""}`,
    connectorCapability: "windows.firewall",
    async readState({ connector, server, credentials, params }) {
      const profile = String(params.profile) as WindowsFirewallProfileName;
      const state = await connector.getWindowsFirewallProfileState(server, credentials, profile);
      return {
        value: `${state.logBlocked}|${state.logAllowed}|${state.logMaxSizeKilobytes ?? 4096}`,
        target: `firewall_profile:${profile}`,
        snapshot: state,
      };
    },
    requestedValue(params, currentValue) {
      const [currentBlocked, currentAllowed, currentMax] = String(currentValue ?? "true|false|4096").split("|");
      const blocked = params.logBlocked !== undefined ? String(Boolean(params.logBlocked)) : currentBlocked;
      const allowed = params.logAllowed !== undefined ? String(Boolean(params.logAllowed)) : currentAllowed;
      const maxKb = params.logMaxSizeKilobytes !== undefined
        ? String(params.logMaxSizeKilobytes)
        : (currentMax && currentMax !== "null" ? currentMax : "4096");
      return `${blocked}|${allowed}|${maxKb}`;
    },
    async apply({ connector, server, credentials, params }, value) {
      const [blocked, allowed, maxKb] = String(value).split("|");
      const maxSize = Number(maxKb);
      if ((blocked !== "true" && blocked !== "false") || (allowed !== "true" && allowed !== "false") || !Number.isInteger(maxSize) || maxSize < 1 || maxSize > 32767) {
        throw new Error("La configuración de logging del perfil de firewall no es válida");
      }
      await connector.setWindowsFirewallProfileLogging(server, credentials, String(params.profile) as WindowsFirewallProfileName, {
        logBlocked: blocked === "true",
        logAllowed: allowed === "true",
        logMaxSizeKilobytes: maxSize,
      });
    },
  }),
  defineOperation({
    id: "windows.network_profile.set_category",
    version: 1,
    title: "Cambiar categoría de perfil de red",
    description: "Cambia la categoría (Private/Public) del perfil de conexión de red de una interfaz, con snapshot y rollback. No permite modificar perfiles de dominio. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: networkProfileCategorySchema,
    summarize: (params: { interfaceIndex: number; category: string }) => `Cambiar interfaz ${params.interfaceIndex} a categoría de red "${params.category}"`,
    connectorCapability: "windows.firewall",
    async readState({ connector, server, credentials, params }) {
      const interfaceIndex = Number(params.interfaceIndex);
      const state = await connector.getWindowsNetworkProfileState(server, credentials, interfaceIndex);
      return { value: state.networkCategory, target: `network_profile:${interfaceIndex}`, snapshot: state };
    },
    requestedValue: (params) => String(params.category),
    validateState(state) {
      if (state.value === "domain") failPrecondition("No se puede cambiar la categoría de un perfil de red de dominio");
      if (state.value === "unknown") failPrecondition("No se pudo determinar la categoría actual del perfil de red");
    },
    async apply({ connector, server, credentials, params }, value) {
      if (value !== "private" && value !== "public") throw new Error("La categoría del perfil de red no es válida");
      await connector.setWindowsNetworkProfileCategory(server, credentials, Number(params.interfaceIndex), value);
    },
  }),
];
